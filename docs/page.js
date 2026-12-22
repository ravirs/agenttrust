// The same checks as `agenttrust verify --evidence`, on a file exported from a real run.
const $ = (id) => document.getElementById(id);
const [original, pem] = await Promise.all([
  fetch("evidence.json").then((r) => r.json()),
  fetch("signing.pub.pem").then((r) => r.text()),
]);

const bytes = (text) => new TextEncoder().encode(text);
const fromBase64 = (text) => Uint8Array.from(atob(text), (c) => c.charCodeAt(0));
async function sha256(text) {
  const hash = new Uint8Array(await crypto.subtle.digest("SHA-256", bytes(text)));
  return [...hash].map((b) => b.toString(16).padStart(2, "0")).join("");
}
const link = (prev, entry) => sha256(`${prev}:${entry.subject_tag}:${entry.content_hash}`);

async function checkpointIsSigned({ seq, hash, time, signature }) {
  try {
    const der = fromBase64(pem.replace(/-----[^-]+-----|\s/g, ""));
    const key = await crypto.subtle.importKey("spki", der, { name: "Ed25519" }, false, ["verify"]);
    return await crypto.subtle.verify("Ed25519", key, fromBase64(signature), bytes(JSON.stringify({ hash, seq, time })));
  } catch {
    return null; // an older browser without Ed25519
  }
}
for (const entry of original.entries) entry.id = entry.seq; // stays the same if a forger renumbers
const signed = await checkpointIsSigned(original.checkpoint);

const tag = await sha256(`agent:${original.agent}`);
const policyHash = await sha256(original.policies[0].text);

async function verify(file) {
  const fail = (seq, text) => ({ seq, text });
  if (signed === false) return fail(null, "The checkpoint signature is not valid.");
  let prev = file.previous_hash, expected = file.entries[0].seq, shown = 0;
  for (const entry of file.entries) {
    if (entry.seq !== expected) return fail(expected, `Entry ${expected} is missing.`);
    if (entry.subject_tag === tag) {
      if ((await sha256(entry.content)) !== entry.content_hash) return fail(entry.seq, `Entry ${entry.seq} was edited.`);
      let body;
      try { ({ body } = JSON.parse(entry.content)); } catch { return fail(entry.seq, `Entry ${entry.seq} is not readable.`); }
      if (body?.policy_sha256 && body.policy_sha256 !== policyHash) return fail(entry.seq, `The policy used by entry ${entry.seq} is missing or was edited.`);
      shown++;
    }
    prev = await link(prev, entry);
    expected++;
  }
  const last = file.entries.at(-1);
  if (last.seq !== file.checkpoint.seq || prev !== file.checkpoint.hash)
    return fail(null, "The hashes agree with each other now, but not with the signed checkpoint. The forger would also need the private signing key.");
  const note = signed === null ? " This browser cannot check the checkpoint's signature." : " The signed checkpoint matches.";
  return { ok: true, text: `All ${shown} entries for this agent are intact and complete.${note}` };
}

const NAMES = {
  "agent.registered": "Agent registered", "approval.given": "Finance approves", "approval.used": "Approval used",
  "action.finished": "Tool finished", "agent.suspended": "Agent suspended", "agent.resumed": "Agent resumed",
};
const ANSWERS = { allow: "allowed", deny: "denied", hold: "held" };
function describe(entry) {
  const source = original.entries.find((e) => e.id === entry.id);
  const { event, body } = JSON.parse(source.content);
  return NAMES[event] ?? `${body.action} ${ANSWERS[body.result]}`;
}

let file, selected, round = 0;
async function show() {
  const mine = ++round;
  const report = await verify(file);
  if (mine !== round) return; // a newer edit is already being checked
  $("verdict").textContent = report.text;
  $("verdict").className = report.ok ? "ok" : "broken";
  $("entries").replaceChildren(...file.entries.filter((e) => e.content !== undefined).map((entry) => {
    const button = document.createElement("button");
    const parts = [["seq", entry.seq], ["", describe(entry)], ["bad", entry.seq === report.seq ? "broken" : ""]];
    for (const [name, text] of parts) {
      const span = document.createElement("span");
      span.className = name;
      span.textContent = text;
      button.append(span);
    }
    button.setAttribute("aria-pressed", entry.id === selected);
    button.addEventListener("click", () => select(entry.id));
    const item = document.createElement("li");
    item.append(button);
    return item;
  }));
}
const find = (id) => file.entries.find((e) => e.id === id);
function select(id) {
  selected = id;
  $("which").textContent = find(id).seq;
  $("content").value = find(id).content;
  return show();
}

const REFUND = original.entries.find((e) => e.content?.includes('"amount_cents":90000')).seq;
const EXPORT = original.entries.find((e) => e.content?.includes('"action":"customers.export"')).seq;
const actions = {
  reset() { file = structuredClone(original); return select(REFUND); },
  edit() {
    const entry = find(REFUND);
    entry.content = entry.content.replaceAll('"amount_cents":90000', '"amount_cents":9000');
    return select(REFUND);
  },
  delete() {
    file.entries = file.entries.filter((e) => e.id !== EXPORT);
    return select(selected === EXPORT ? REFUND : selected);
  },
  async rehash() {
    // What a forger with full control of the file would do: close any gap and redo every hash.
    for (const [i, entry] of file.entries.entries()) {
      const seq = original.entries[0].seq + i;
      if (entry.content !== undefined) {
        entry.content = entry.content.replace(`"seq":${entry.seq},`, `"seq":${seq},`);
        entry.content_hash = await sha256(entry.content);
      }
      entry.seq = seq;
    }
    return select(selected);
  },
};
document.querySelectorAll("[data-try]").forEach((b) => b.addEventListener("click", () => actions[b.dataset.try]()));
$("content").addEventListener("input", (event) => {
  find(selected).content = event.target.value;
  show();
});
await actions.reset();
