// The row under the box: text that the answer has to contain, and whether it's a regular expression.

import { type Crib, MAX_CRIB_CHARS, NO_CRIB, toRegex } from "../lib/crib";
import { byId, setError } from "../shell/dom";
import { CRIB_INVALID, CRIB_TOO_LONG } from "./words";

export class CribRow {
  readonly field = byId<HTMLInputElement>("crib");
  private readonly box = byId<HTMLInputElement>("crib-regex");
  private readonly error = byId("crib-error");
  /** What was checked last, or is being checked. */
  private checked = "";
  /** Settled once that is known. */
  private answer: Promise<void> = Promise.resolve();
  /** What is wrong with it. */
  problem: string | null = null;

  /** `isValid` says whether Ciphey can read a regular expression, or null if it can't say. */
  constructor(private readonly isValid: (regex: string) => Promise<boolean | null>) {
    this.field.addEventListener("input", () => void this.check());
    this.box.addEventListener("change", () => void this.check());
  }

  /** The regular expression for a search, or "". */
  get regex(): string {
    return toRegex({ text: this.field.value, isRegex: this.box.checked });
  }

  /** Whether only Ciphey, which may still be loading, can tell if a search can use it. */
  get isRegex(): boolean {
    return this.box.checked;
  }

  set({ text, isRegex }: Crib): void {
    this.field.value = text;
    this.box.checked = isRegex;
    this.checked = "";
    this.show(null);
  }

  clear(): void {
    this.set(NO_CRIB);
  }

  /** Looks whether Ciphey can read what the row has, and says what is wrong under it. */
  check(): Promise<void> {
    const { regex } = this;
    if (regex === this.checked) return this.answer;
    this.checked = regex;
    this.answer = Promise.resolve();
    if (regex.length > MAX_CRIB_CHARS) this.show(CRIB_TOO_LONG);
    else if (!this.box.checked || regex === "") this.show(null);
    else {
      this.answer = this.isValid(regex).then((ok) => {
        // (if it can't say, the search will)
        if (this.checked === regex) this.show(ok === false ? CRIB_INVALID : null);
      });
    }
    return this.answer;
  }

  private show(problem: string | null): void {
    this.problem = problem;
    setError(this.field, this.error, problem);
  }
}
