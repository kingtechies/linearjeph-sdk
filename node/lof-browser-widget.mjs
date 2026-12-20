/**
 * @linearjeph/sdk/lof/browser/widget: the optional drop-in element. Importing this file does nothing until you call
 * defineChallengeElement(); then `<lof-challenge sitekey="lofpk_...">` works inside any form.
 */
import { solveChallenge, startBehaviour } from "./lof-browser.mjs";

const G = globalThis;
/**
 * Register `<lof-challenge sitekey="lofpk_..." [base-url] [field-name="lof_token"] [eager]>`. Inside a form it adds a hidden
 * input holding the pass token. By default it starts on the first interaction with the form (so behaviour signals exist);
 * with `eager` it starts on load. A submit before the token is ready waits for it. Returns false where custom elements are
 * unavailable. Events: `lof-pass` (detail.token), `lof-error`.
 */
export function defineChallengeElement(tag = "lof-challenge", win = G) {
  if (!win.customElements || !win.HTMLElement) return false;
  if (win.customElements.get(tag)) return true;
  class LofChallenge extends win.HTMLElement {
    connectedCallback() {
      const form = this.closest && this.closest("form");
      this.style.display = "block";
      this.setAttribute("role", "status");
      this.setAttribute("aria-live", "polite");
      this.textContent = "";
      this._state = "idle";
      this._behaviour = startBehaviour({ win });
      this._input = win.document.createElement("input");
      this._input.type = "hidden";
      this._input.name = this.getAttribute("field-name") || "lof_token";
      (form || this).appendChild(this._input);
      const start = () => this.verify();
      if (this.hasAttribute("eager") || !form) start();
      else {
        form.addEventListener("focusin", start, { once: true });
        form.addEventListener("pointerdown", start, { once: true });
        this._onSubmit = (e) => {
          if (this._input.value) return;
          e.preventDefault();
          this.verify()
            .then(() => this._input.value && (form.requestSubmit ? form.requestSubmit() : form.submit()))
            .catch(() => {});
        };
        form.addEventListener("submit", this._onSubmit);
      }
    }
    disconnectedCallback() {
      if (this._behaviour) this._behaviour.stop();
      clearTimeout(this._timer);
    }
    verify() {
      if (this._promise) return this._promise;
      this.textContent = "Verifying...";
      this._promise = solveChallenge({ sitekey: this.getAttribute("sitekey"), baseUrl: this.getAttribute("base-url") || undefined, behaviour: this._behaviour })
        .then((r) => {
          this._input.value = r.token;
          this.textContent = "Verified";
          this.dispatchEvent(new win.CustomEvent("lof-pass", { detail: { token: r.token }, bubbles: true }));
          this._timer = setTimeout(() => {
            this._input.value = "";
            this._promise = null;
            this.verify().catch(() => {});
          }, 4 * 60 * 1000);
        })
        .catch((e) => {
          this._promise = null;
          this.textContent = "Verification failed. Reload and try again.";
          this.dispatchEvent(new win.CustomEvent("lof-error", { detail: { message: e.message }, bubbles: true }));
        });
      return this._promise;
    }
  }
  win.customElements.define(tag, LofChallenge);
  return true;
}
