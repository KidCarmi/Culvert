package surface

// Executable regressions for the frontend extractor (frontend/extract.js).
// They run the real extractor under Node against a fixture tree, so they need
// node and the TypeScript compiler: NODE_PATH (as the trusted job sets it) or
// the repository's own frontend/node_modules.

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// runExtractor runs extract.js against a fixture frontend tree and returns
// the parsed extract.
func runExtractor(t *testing.T, files map[string]string) *Frontend {
	t.Helper()
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not installed: the frontend extractor cannot be exercised here")
	}
	nodePath := os.Getenv("NODE_PATH")
	if nodePath == "" {
		nodePath, _ = filepath.Abs("../../../frontend/node_modules")
	}
	probe := exec.CommandContext(context.Background(), node, "-e", `require("typescript")`) // #nosec G204 -- fixed probe
	probe.Env = append(os.Environ(), "NODE_PATH="+nodePath)
	if probe.Run() != nil {
		t.Skip("the TypeScript compiler is not resolvable (set NODE_PATH): the frontend extractor cannot be exercised here")
	}
	root := t.TempDir()
	writeFiles(t, root, files)
	extract, err := filepath.Abs("frontend/extract.js")
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(context.Background(), node, extract, root) // #nosec G204 -- fixed script, test-written tree
	cmd.Env = append(os.Environ(), "NODE_PATH="+nodePath)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("extract.js failed: %v\n%s", err, stderr.String())
	}
	fe, err := LoadFrontend(bytes.NewReader(out))
	if err != nil {
		t.Fatal(err)
	}
	return fe
}

// Codex finding A: the run state of an enclosing suite (describe.skip and
// its relatives, a group-level test.skip(), a skipping hook, a conditional
// declaration) propagates to every test nested in it, at any depth. A
// test whose enclosing context can stop it from running is not "runs".
func TestExtractor_EnclosingSuiteSkipPropagatesToNestedTests(t *testing.T) {
	const imports = "import { beforeEach, describe, expect, it, test } from \"vitest\";\n"
	fe := runExtractor(t, map[string]string{
		"src/test/suites.test.ts": imports + `
describe.skip("skipped suite", () => {
  it("in describe.skip", () => { expect(1).toBe(1); });
});
describe.skip("deep outer", () => {
  describe("deep middle", () => {
    describe("deep inner", () => {
      it("three levels under describe.skip", () => {});
    });
  });
});
describe.todo("todo suite", () => { it("in describe.todo", () => {}); });
xdescribe("x suite", () => { it("in xdescribe", () => {}); });
describe.skipIf(true)("skipIf suite", () => { it("in describe.skipIf", () => {}); });
describe.runIf(false)("runIf suite", () => { it("in describe.runIf", () => {}); });
describe.each([])("each %s", () => { it("in describe.each", () => {}); });
describe("plain outer", () => {
  describe.skip("skipped inner", () => { it("in a skipped inner suite", () => {}); });
  it("sibling of a skipped inner suite", () => {});
  it.skip("own skip", () => {});
  it("sibling of an own skip", () => {});
});
describe("hooked", () => {
  beforeEach((ctx) => { ctx.skip(); });
  it("under a skipping hook", () => {});
});
describe.only("focused", () => { describe.concurrent("concurrent", () => { it("in describe.only and describe.concurrent", () => {}); }); });
if (process.env.FLAG) {
  it("declared conditionally", () => {});
}
[1].forEach(() => { it("declared in a loop callback", () => {}); });
it("top level", () => {});
`,
		"e2e/groups.spec.ts": `import { test } from "@playwright/test";
test.describe.skip("pw skipped", () => { test("in test.describe.skip", async () => {}); });
test.describe.fixme("pw fixme", () => { test("in test.describe.fixme", async () => {}); });
test.describe("pw conditional", () => {
  test.skip(process.env.CI === undefined, "qualification only");
  test.describe("pw nested", () => { test("under a group-level test.skip", async () => {}); });
});
test.describe.serial("pw serial", () => { test("in test.describe.serial", async () => {}); });
test("pw top level", async () => {});
`,
		"e2e/file-skip.spec.ts": `import { test } from "@playwright/test";
test.skip(process.env.DIR === undefined, "evidence only");
test("under a file-level test.skip", async () => {});
`,
	})
	const vitestFile, groupsFile, fileSkipFile = "frontend/src/test/suites.test.ts", "frontend/e2e/groups.spec.ts", "frontend/e2e/file-skip.spec.ts"
	for _, c := range []struct{ file, title, want string }{
		// Negative controls: an enclosing context can stop the test.
		{vitestFile, "in describe.skip", "skippable"},
		{vitestFile, "three levels under describe.skip", "skippable"},
		{vitestFile, "in describe.todo", "skippable"},
		{vitestFile, "in xdescribe", "skippable"},
		{vitestFile, "in describe.skipIf", "skippable"},
		{vitestFile, "in describe.runIf", "skippable"},
		{vitestFile, "in describe.each", "skippable"}, // an empty table runs nothing
		{vitestFile, "in a skipped inner suite", "skippable"},
		{vitestFile, "own skip", "skippable"},
		{vitestFile, "under a skipping hook", "skippable"},
		{vitestFile, "declared conditionally", "skippable"},
		{vitestFile, "declared in a loop callback", "skippable"},
		{groupsFile, "in test.describe.skip", "skippable"},
		{groupsFile, "in test.describe.fixme", "skippable"},
		{groupsFile, "under a group-level test.skip", "skippable"},
		{fileSkipFile, "under a file-level test.skip", "skippable"},
		// Positive controls: ordinary, focused and ordering suites still run,
		// and a skipped sibling does not taint its neighbours.
		{vitestFile, "sibling of a skipped inner suite", "runs"},
		{vitestFile, "sibling of an own skip", "runs"},
		{vitestFile, "in describe.only and describe.concurrent", "runs"},
		{vitestFile, "top level", "runs"},
		{groupsFile, "in test.describe.serial", "runs"},
		{groupsFile, "pw top level", "runs"},
	} {
		if got := fe.Tests[frontendTestKey(c.file, c.title)]; got != c.want {
			t.Errorf("%s %q labelled %q, want %q", c.file, c.title, got, c.want)
		}
	}
}
