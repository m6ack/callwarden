import { Warden, CallWardenDenied, CallWardenConfirmRequired } from "../index.mjs";
const warden = Warden.fromFiles({ policyPath: "policies/personal-assistant-v1.json", registryPath: "policies/personal-assistant-registry.example.json" });
const session = warden.newSession("quickstart");
const readFile = session.guard("read_file", async (args) => `read ${args.path}`);
const deleteFile = session.guard("file_delete", async (args) => `deleted ${args.path}`);
try {
  console.log(await readFile({ path: "/tmp/notes.txt" }));
  await deleteFile({ path: "/tmp/old.txt" });
} catch (err) {
  if (err instanceof CallWardenConfirmRequired) console.log("needs confirm:", err.challengeId); else throw err;
}
try { await readFile({ path: "/home/alice/project/.env" }); }
catch (err) { if (err instanceof CallWardenDenied) console.log("blocked", err.reasonCode); else throw err; }
finally { await warden.close(); }
