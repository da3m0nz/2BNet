"use strict";
// Carries location questions from the page to the extension and back.
addEventListener("2bnet-where", async e => {
  let p = null;
  try { p = await chrome.runtime.sendMessage({ type: "where" }); } catch { /* the extension was reloaded */ }
  dispatchEvent(new CustomEvent("2bnet-here", { detail: JSON.stringify({ id: e.detail, p }) }));
});
