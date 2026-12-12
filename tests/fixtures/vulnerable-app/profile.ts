// INTENTIONALLY VULNERABLE TEST FIXTURE — DO NOT USE IN PRODUCTION
import crypto from "crypto";

export function renderProfile(element: HTMLElement, username: string) {
  // TSS-XSS-001: DOM XSS
  element.innerHTML = username;
  // TSS-CRY-001: Weak hash
  return crypto.createHash("sha1").update(username).digest("hex");
}
