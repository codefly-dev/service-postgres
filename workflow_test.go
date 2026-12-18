package main

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

type workflowDefinition struct {
	Permissions map[string]string      `yaml:"permissions"`
	Concurrency workflowConcurrency    `yaml:"concurrency"`
	Jobs        map[string]workflowJob `yaml:"jobs"`
}

type workflowConcurrency struct {
	Group string `yaml:"group"`
	// Actions accepts either a literal or an expression here, so a bool-typed
	// field would fail to parse a workflow that varies it per event.
	CancelInProgress any `yaml:"cancel-in-progress"`
}

type workflowJob struct {
	If             string            `yaml:"if"`
	Needs          workflowNeeds     `yaml:"needs"`
	Permissions    map[string]string `yaml:"permissions"`
	TimeoutMinutes int               `yaml:"timeout-minutes"`
	Steps          []workflowStep    `yaml:"steps"`
	Uses           string            `yaml:"uses"`
	With           map[string]any    `yaml:"with"`
}

// workflowNeeds is a job's `needs`, which Actions accepts as one name or a list.
type workflowNeeds []string

func (needs *workflowNeeds) UnmarshalYAML(value *yaml.Node) error {
	if value.Kind == yaml.ScalarNode {
		*needs = workflowNeeds{value.Value}
		return nil
	}
	var names []string
	if err := value.Decode(&names); err != nil {
		return err
	}
	*needs = names
	return nil
}

type workflowStep struct {
	Name string            `yaml:"name"`
	If   string            `yaml:"if"`
	Uses string            `yaml:"uses"`
	Run  string            `yaml:"run"`
	With map[string]any    `yaml:"with"`
	Env  map[string]string `yaml:"env"`
}

// TestCIWorkflowEnforcesMigrationRegression locks the wiring that keeps the
// dirty-migration fail-closed regression actually running in CI. It must run
// unconditionally, after the runtime image is built locally (so it needs no
// registry credentials, which this job only acquires later), and it must declare
// SERVICE_POSTGRES_TEST_IMAGE — the flag that turns a missing docker daemon into
// a failure instead of a skip. Without these, the regression can silently stop
// enforcing anything while the build stays green.
func TestCIWorkflowEnforcesMigrationRegression(t *testing.T) {
	imageJob := readWorkflow(t, ".github/workflows/ci.yml").Jobs["image"]

	buildIndex, _ := findWorkflowStepAt(t, imageJob, "Build runtime image")
	regressionIndex, regression := findWorkflowStepAt(t, imageJob, "Migration fail-closed regression")
	require.Less(t, buildIndex, regressionIndex, "the regression must run after the image it uses is built")

	require.Empty(t, regression.If, "the regression must never be conditionally skipped")
	require.Equal(t, "service-postgres:test", regression.Env["SERVICE_POSTGRES_TEST_IMAGE"],
		"the regression must run against the locally built image, which also makes the prerequisite mandatory")
	require.Contains(t, regression.Run, "TestDirtyMigrationFailsClosed")

	// The unit-test step deliberately carries no container-booting test; the
	// regression must therefore be excluded there and present here, not neither.
	unitTests := findWorkflowStep(t, readWorkflow(t, ".github/workflows/ci.yml").Jobs["unit"], "Run unit tests")
	require.Contains(t, unitTests.Run, "TestDirtyMigrationFailsClosed",
		"the unit-test step must exclude the container-booting regression")
}

func TestCIWorkflowValidatesLockedImageForEveryPullRequest(t *testing.T) {
	workflow := readWorkflow(t, ".github/workflows/ci.yml")
	require.Equal(t, map[string]string{"contents": "read"}, workflow.Permissions)
	require.Equal(t, map[string]string{"contents": "read"}, workflow.Jobs["ci"].Permissions)
	require.Equal(t, map[string]string{
		"contents": "read",
		"packages": "write",
	}, workflow.Jobs["image"].Permissions)
	require.Regexp(t, `@[0-9a-f]{40}$`, workflow.Jobs["ci"].Uses)

	require.Equal(t, map[string]string{"contents": "read"}, workflow.Jobs["unit"].Permissions)
	require.Equal(t, map[string]string{"contents": "read"}, workflow.Jobs["runtime-library"].Permissions)
	require.Equal(t, map[string]string{
		"contents": "read",
		"packages": "write",
	}, workflow.Jobs["tag"].Permissions)

	unitTests := findWorkflowStep(t, workflow.Jobs["unit"], "Run unit tests")
	require.Empty(t, unitTests.If)
	require.Empty(t, workflow.Jobs["unit"].If)
	require.Equal(t, workflowNeeds{"image"}, workflow.Jobs["unit"].Needs, "bootstrap and fixture tests pull the locked digest")
	// The arm64 case of the bootstrap image build test needs the emulator in
	// the job that runs it.
	findWorkflowAction(t, workflow.Jobs["unit"], "docker/setup-qemu-action")
	// The shared workflow's test job runs the same test on a runner of its own.
	require.Contains(t, workflow.Jobs["ci"].With["setup-run"], "tonistiigi/binfmt --install arm64")
	library := findWorkflowStep(t, workflow.Jobs["runtime-library"], "Qualify standalone runtime library")
	require.Empty(t, library.If)
	require.Empty(t, workflow.Jobs["runtime-library"].If)
	// The lifecycle contract drives a real agent against the LOCKED runtime
	// image, so it cannot run in the pre-publish unit-test step: a commit that
	// relocks the digest would send it pulling an image this job has not pushed
	// yet. It runs unconditionally once that image is verified present.
	require.Contains(t, unitTests.Run, "TestLifecycleContractDocker")
	lifecycle := findWorkflowStep(t, workflow.Jobs["image"], "Run runtime lifecycle tests")
	require.Empty(t, lifecycle.If)
	require.Contains(t, lifecycle.Run, "^(TestLifecycleContractDocker|TestDestroyLoadedDockerContainer)$")

	smoke := findWorkflowStep(t, workflow.Jobs["image"], "Smoke test runtime image")
	require.Contains(t, smoke.Run, "--read-only")
	require.Contains(t, smoke.Run, "--tmpfs /var/run/postgresql:uid=70,gid=70")
	require.Contains(t, smoke.Run, "--tmpfs /tmp:uid=70,gid=70")

	verify := findWorkflowStep(t, workflow.Jobs["image"], "Verify published runtime image")
	require.Contains(t, verify.Run, `--config "$anonymous_docker_config"`)
	require.Contains(t, verify.Run, `"$RUNTIME_IMAGE"`)
	require.Contains(t, verify.Run, `"linux/amd64"`)
	require.Contains(t, verify.Run, `"linux/arm64"`)

	imageJob := workflow.Jobs["image"]
	candidateIndex, candidate := findWorkflowStepAt(t, imageJob, "Publish runtime image candidate")
	verifyCandidateIndex, verifyCandidate := findWorkflowStepAt(t, imageJob, "Verify runtime image candidate")
	publishedIndex, _ := findWorkflowStepAt(t, imageJob, "Verify published runtime image")
	lifecycleIndex, _ := findWorkflowStepAt(t, imageJob, "Run runtime lifecycle tests")
	scanIndex, scan := findWorkflowStepAt(t, imageJob, "Scan published runtime image")
	// The unit tests, runtime library and image each gate the tag, so the
	// tag move lives in a job of its own that needs all three: everything that
	// gated the tag as an earlier step of one job still gates it.
	tagJob := workflow.Jobs["tag"]
	require.ElementsMatch(t, []string{"unit", "runtime-library", "image"}, []string(tagJob.Needs))
	require.Empty(t, tagJob.If, "a condition on the job would skip the image evidence with the tag")
	tagIndex, tag := findWorkflowStepAt(t, tagJob, "Tag verified runtime image")
	require.Less(t, candidateIndex, verifyCandidateIndex)
	require.Less(t, verifyCandidateIndex, publishedIndex)
	unitIndex, _ := findWorkflowStepAt(t, imageJob, "Run unit tests")
	require.Less(t, publishedIndex, unitIndex, "bootstrap and fixture tests pull the locked runtime digest")
	require.Less(t, unitIndex, lifecycleIndex)
	require.Less(t, lifecycleIndex, scanIndex)
	// Producing image evidence pulls every platform from the registry, so it
	// must not stand between the verified digest and the tag move: a transient
	// registry failure would strand the shared tag on the previous digest with
	// nothing to retry it. The vulnerability scan above reads a local tar and
	// keeps its place ahead of the tag for exactly that reason.
	inventoryIndex, inventory := findWorkflowStepAt(t, tagJob, "Inventory published runtime image")
	uploadIndex, upload := findWorkflowStepAt(t, tagJob, "Upload image SBOM evidence")
	require.Less(t, tagIndex, inventoryIndex)
	require.Less(t, inventoryIndex, uploadIndex)
	require.Empty(t, inventory.If, "image evidence must never be conditionally skipped")
	require.Contains(t, inventory.Run, `jq -er '.platforms[]' runtime-image.json`,
		"every locked platform is inventoried, not just the one the runner happens to be")
	require.Contains(t, inventory.Run, "anchore/syft@sha256:")
	require.Contains(t, inventory.Run, ".platform.variant",
		"a platform's variant is part of its identity, or one selection matches two manifests")
	require.Contains(t, inventory.Run, "expected exactly one manifest",
		"a selection matching several manifests must fail rather than name two digests")
	require.Contains(t, inventory.Run, `"registry:$RUNTIME_NAME@$child"`,
		"evidence is scanned from the platform's child digest")
	require.Regexp(t, `@[0-9a-f]{40}$`, upload.Uses)
	require.Equal(t, "/tmp/image-sbom", upload.With["path"])
	require.Equal(t,
		"type=image,name=${{ steps.runtime.outputs.name }},push-by-digest=true,name-canonical=true,push=true,rewrite-timestamp=true",
		candidate.With["outputs"],
	)
	require.Equal(t, false, candidate.With["provenance"])
	require.Equal(t, false, candidate.With["sbom"])
	require.Contains(t, verifyCandidate.Run, `"$ACTUAL_DIGEST" != "$EXPECTED_DIGEST"`)
	require.Contains(t, scan.Run, `docker save --output /tmp/service-postgres-image.tar "$RUNTIME_IMAGE"`)
	require.Equal(t, `.github/scripts/tag-runtime-image.sh "$RUNTIME_TAG"`, strings.TrimSpace(tag.Run))
	require.Equal(t, map[string]string{
		"EXPECTED_DIGEST": "${{ steps.runtime.outputs.digest }}",
		"RUNTIME_IMAGE":   "${{ steps.runtime.outputs.reference }}",
		"RUNTIME_TAG":     "${{ steps.runtime.outputs.tag_reference }}",
	}, tag.Env)

	buildx := findWorkflowAction(t, imageJob, "docker/setup-buildx-action")
	require.Equal(t,
		"image=moby/buildkit@sha256:2f5adac4ecd194d9f8c10b7b5d7bceb5186853db1b26e5abd3a657af0b7e26ec",
		buildx.With["driver-opts"],
	)
}

// The runtime tag string is read from runtime-image.json, so every branch
// resolves the same one and the ref-keyed concurrency group does not serialize
// branches against each other. Only a push may move it: a PR build that did
// would race every other PR on that single tag, and would repoint what releases
// consume before merging. (The candidate publish keeps the wider guard, which is
// why the asymmetry above it is deliberate: it pushes by digest, moves no tag,
// and the verification after it needs that push for a same-repo PR that relocks
// the digest.)
//
// The guard is matched loosely because Actions treats `${{ ... }}` around it as
// equivalent; what must not reappear is any pull_request term.
func TestCIWorkflowMovesTheSharedRuntimeTagOnlyOnPush(t *testing.T) {
	tag := findWorkflowStep(t, readWorkflow(t, ".github/workflows/ci.yml").Jobs["tag"],
		"Tag verified runtime image")

	require.Contains(t, tag.If, "github.event_name == 'push'")
	require.NotContains(t, tag.If, "pull_request",
		"a pull request must not move the tag every other branch resolves")
}

// Restricting the tag to pushes leaves exactly one run able to move it, so that
// run must survive to reach the step. Cancelling it on the next merge would
// strand the tag on the previous digest with nothing to retry it, and pull
// requests — which move no tag — stay cancellable. Queueing pushes instead of
// cancelling them is what makes the job timeout load-bearing: without it a hung
// registry read blocks every later merge, not just its own run.
func TestCIWorkflowNeverCancelsTheRunThatMovesTheTag(t *testing.T) {
	workflow := readWorkflow(t, ".github/workflows/ci.yml")

	require.Equal(t, "${{ github.workflow }}-${{ github.ref }}", workflow.Concurrency.Group)
	require.Equal(t, "${{ github.event_name == 'pull_request' }}", workflow.Concurrency.CancelInProgress)
	for _, name := range []string{"unit", "runtime-library", "image", "tag"} {
		require.NotZerof(t, workflow.Jobs[name].TimeoutMinutes,
			"job %s: a queued push must not wait out GitHub's six-hour default", name)
	}
}

func TestReleaseWorkflowRetagsLockedImageWithLeastPrivilege(t *testing.T) {
	workflow := readWorkflow(t, ".github/workflows/releaser.yml")
	require.Equal(t, map[string]string{"contents": "read"}, workflow.Permissions)
	require.Equal(t, map[string]string{
		"contents": "read",
		"packages": "write",
	}, workflow.Jobs["image"].Permissions)
	require.Equal(t, map[string]string{"contents": "read"}, workflow.Jobs["release"].Permissions)
	require.Equal(t, map[string]string{"contents": "read"}, workflow.Jobs["backfill"].Permissions)
	require.Regexp(t, `@[0-9a-f]{40}$`, workflow.Jobs["release"].Uses)

	imageJob := workflow.Jobs["image"]
	for _, step := range imageJob.Steps {
		require.NotContains(t, step.Uses, "docker/build-push-action")
	}
	// The release publishes two tags and reads both back, which is the same
	// propagation race the CI step hit, so it has to go through the same
	// retrying script rather than its own create-then-inspect.
	publish := findWorkflowStep(t, imageJob, "Publish release image tags")
	require.NotContains(t, publish.Run, "docker buildx imagetools",
		"the release must not read a tag back on its own")
	require.Equal(t, "${{ github.ref_name }}", publish.Env["RELEASE_TAG"])

	// Two releases publishing at once each see the other's digest on the shared
	// runtime tag, and the read-back retry holds that window open for minutes.
	require.Equal(t, "${{ github.workflow }}", workflow.Concurrency.Group)
	require.Equal(t, false, workflow.Concurrency.CancelInProgress,
		"cancelling would abandon a half-published release")
	require.NotZero(t, imageJob.TimeoutMinutes,
		"a hung registry read must not run to GitHub's six-hour default")
	buildx := findWorkflowAction(t, imageJob, "docker/setup-buildx-action")
	require.Equal(t,
		"image=moby/buildkit@sha256:2f5adac4ecd194d9f8c10b7b5d7bceb5186853db1b26e5abd3a657af0b7e26ec",
		buildx.With["driver-opts"],
	)

	for _, step := range workflow.Jobs["backfill"].Steps {
		if step.Uses != "" {
			require.Regexp(t, `@[0-9a-f]{40}$`, step.Uses)
		}
	}
}

func TestRuntimeDockerfilePinsReproducibleBuildInputs(t *testing.T) {
	content, err := os.ReadFile("Dockerfile")
	require.NoError(t, err)
	dockerfile := string(content)
	require.Contains(t, dockerfile, "# syntax=docker/dockerfile:1.7@sha256:")
	require.Contains(t, dockerfile, "ARG POSTGRES_IMAGE=postgres:17.12-alpine3.25@sha256:")
	require.Contains(t, dockerfile, "ARG SOURCE_DATE_EPOCH=0")
	require.Contains(t, dockerfile, "build-base=0.5-r4")
	require.Contains(t, dockerfile, "clang22=22.1.8-r1")
	require.Contains(t, dockerfile, "llvm22-dev=22.1.8-r1")
	require.Contains(t, dockerfile, "oils-for-unix=0.37.0-r0")
	require.Contains(t, dockerfile, "oils-for-unix-binsh=0.37.0-r0 '!busybox' '!busybox-binsh' '!ssl_client'")
	require.Contains(t, dockerfile, "test ! -e /bin/busybox")
	require.Contains(t, dockerfile, "krb5-libs=1.22.4-r0")
	require.Contains(t, dockerfile, "libcrypto3=3.5.10-r0")
	require.Contains(t, dockerfile, "libssl3=3.5.10-r0")
	require.Contains(t, dockerfile, "libuuid=2.42.4-r3")
	require.Contains(t, dockerfile, "libxml2=2.13.9-r5")
	require.Contains(t, dockerfile, "xz-libs=5.8.5-r0")
	require.Contains(t, dockerfile, "musl=1.2.6-r7")
	require.Contains(t, dockerfile, "musl-utils=1.2.6-r7")
	require.Contains(t, dockerfile, "zlib=1.4-r0")
	require.Contains(t, dockerfile, "su-exec=0.3-r0")
	require.Contains(t, dockerfile, "RUN rm /usr/local/bin/gosu")
	require.Contains(t, dockerfile, "ln -s /sbin/su-exec /usr/local/bin/gosu")
	require.Contains(t, dockerfile, "rm /var/log/apk.log")
	require.NotContains(t, dockerfile, "FROM scratch")
	require.NotContains(t, dockerfile, "COPY --from=runtime / /")
}

func readWorkflow(t *testing.T, path string) workflowDefinition {
	t.Helper()
	content, err := os.ReadFile(path)
	require.NoError(t, err)
	var workflow workflowDefinition
	require.NoError(t, yaml.Unmarshal(content, &workflow))
	return workflow
}

func findWorkflowStep(t *testing.T, job workflowJob, name string) workflowStep {
	t.Helper()
	_, step := findWorkflowStepAt(t, job, name)
	return step
}

func findWorkflowStepAt(t *testing.T, job workflowJob, name string) (int, workflowStep) {
	t.Helper()
	for index, step := range job.Steps {
		if step.Name == name {
			return index, step
		}
	}
	var names []string
	for _, step := range job.Steps {
		names = append(names, step.Name)
	}
	t.Fatalf("workflow step %q not found in %s", name, strings.Join(names, ", "))
	return -1, workflowStep{}
}

func findWorkflowAction(t *testing.T, job workflowJob, action string) workflowStep {
	t.Helper()
	for _, step := range job.Steps {
		if strings.Contains(step.Uses, action) {
			return step
		}
	}
	t.Fatalf("workflow action %q not found", action)
	return workflowStep{}
}

// releaser.yml's image job only runs on a v* tag push, so nothing else exercises
// this step before a real release. Running its own shell against a fake registry
// covers the wiring the string assertions cannot: that the tags it derives from
// the lock are the ones published, that a lagging read is retried rather than
// fatal, and that the script is invoked the way the step actually invokes it.
func TestReleaseStepPublishesBothLockedTagsPastALaggingRead(t *testing.T) {
	var lock struct {
		Name   string `json:"name"`
		Tag    string `json:"tag"`
		Digest string `json:"digest"`
	}
	content, err := os.ReadFile("runtime-image.json")
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(content, &lock))

	imageJob := readWorkflow(t, ".github/workflows/releaser.yml").Jobs["image"]
	publish := findWorkflowStep(t, imageJob, "Publish release image tags")
	log := filepath.Join(t.TempDir(), "docker.log")
	command := exec.Command("bash", "-c", publish.Run)
	command.Env = append(os.Environ(),
		"PATH="+fakeDocker(t)+string(os.PathListSeparator)+os.Getenv("PATH"),
		"DOCKER_LOG="+log,
		"DOCKER_FAILED_READS=1",
		"DOCKER_STALE_READS=0",
		"DOCKER_STALE_DIGEST="+staleDigest,
		"DOCKER_DIGEST="+lock.Digest,
		"DOCKER_UNREADABLE_TAG=",
		"RELEASE_TAG=v0.0.130",
	)
	output, err := command.CombinedOutput()

	require.NoErrorf(t, err, "output: %s", output)
	calls := readCalls(t, log)
	require.Equal(t,
		"buildx imagetools create --tag "+lock.Name+":v0.0.130 --tag "+lock.Name+":"+lock.Tag+
			" "+lock.Name+"@"+lock.Digest+" ",
		calls[0],
		"the release publishes exactly the two references the lock describes",
	)
	require.Len(t, calls, 5, "one create, then each tag read past its 404")
}
