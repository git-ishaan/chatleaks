import assert from "node:assert/strict";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { after, describe, it } from "node:test";
import { checkPrompt, claudeSettingsPath, GUARD_COMMAND, guardStatus, installGuard, uninstallGuard } from "../src/guard.js";
import { cleanup, fakeSecrets, tempDir } from "./helpers.js";

after(cleanup);

const event = (prompt: string) => JSON.stringify({ session_id: "s", transcript_path: "/t", cwd: "/w", hook_event_name: "UserPromptSubmit", prompt });

describe("guard check (F8, A11)", () => {
  it("blocks a prompt containing a fake AWS key, without echoing it", () => {
    const { aws } = fakeSecrets();
    const v = checkPrompt(event(`why does this fail? AWS_ACCESS_KEY_ID=${aws}`));
    assert.equal(v.block, true);
    assert.match(v.message, /blocked this prompt: it contains a secret: AWS access key \(AKIA…\)/);
    assert.ok(!v.message.includes(aws));
  });

  it("lets ordinary prompts through", () => {
    assert.equal(checkPrompt(event("refactor the cart total to use reduce")).block, false);
    assert.equal(checkPrompt("").block, false);
  });
});

describe("guard install / uninstall (A12)", () => {
  it("adds one hook, is idempotent, and uninstall restores the file byte for byte", () => {
    const home = tempDir();
    const state = join(home, ".chatleaks");
    const settings = claudeSettingsPath(home);
    mkdirSync(join(home, ".claude"), { recursive: true });
    const original = '{\n    "theme": "dark",\n    "hooks": { "PostToolUse": [ { "matcher": "Edit", "hooks": [ { "type": "command", "command": "fixslop --hook claude" } ] } ] }\n}\n';
    writeFileSync(settings, original);

    assert.equal(installGuard(home, state).changed, true);
    assert.equal(installGuard(home, state).changed, false, "second install changes nothing");
    const json = JSON.parse(readFileSync(settings, "utf8"));
    assert.equal(json.theme, "dark");
    assert.equal(json.hooks.PostToolUse.length, 1, "other hooks kept");
    assert.deepEqual(json.hooks.UserPromptSubmit, [{ hooks: [{ type: "command", command: GUARD_COMMAND, timeout: 10 }] }]);
    assert.equal(guardStatus(home).installed, true);

    const r = uninstallGuard(home, state);
    assert.equal(r.restoredExactly, true);
    assert.equal(readFileSync(settings, "utf8"), original);
    assert.equal(guardStatus(home).installed, false);
  });

  it("removes the settings file again if install created it", () => {
    const home = tempDir();
    installGuard(home, join(home, ".chatleaks"));
    assert.ok(existsSync(claudeSettingsPath(home)));
    uninstallGuard(home, join(home, ".chatleaks"));
    assert.ok(!existsSync(claudeSettingsPath(home)));
  });

  it("after the user edits settings, removes only chatleaks' entry", () => {
    const home = tempDir();
    const state = join(home, ".chatleaks");
    installGuard(home, state);
    const settings = claudeSettingsPath(home);
    const edited = JSON.parse(readFileSync(settings, "utf8"));
    edited.model = "opus";
    edited.hooks.UserPromptSubmit.push({ hooks: [{ type: "command", command: "other-tool" }] });
    writeFileSync(settings, JSON.stringify(edited));
    const r = uninstallGuard(home, state);
    assert.equal(r.restoredExactly, false);
    const after = JSON.parse(readFileSync(settings, "utf8"));
    assert.equal(after.model, "opus");
    assert.deepEqual(after.hooks.UserPromptSubmit, [{ hooks: [{ type: "command", command: "other-tool" }] }]);
  });

  it("won't touch a settings file that isn't valid JSON", () => {
    const home = tempDir();
    mkdirSync(join(home, ".claude"), { recursive: true });
    writeFileSync(claudeSettingsPath(home), "{ not json");
    assert.throws(() => installGuard(home, join(home, ".chatleaks")), /isn't valid JSON/);
    assert.equal(readFileSync(claudeSettingsPath(home), "utf8"), "{ not json");
  });
});
