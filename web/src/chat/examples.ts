// The examples of the chat's first view: a press puts one in the box, to be sent or changed.

import { EXAMPLES } from "../decode/examples";

export interface Prompt {
  id: string;
  label: string;
  message: string;
  /** What its card shows, if the message is too long to be read there. */
  preview?: string;
  /** What the text in it says. */
  plaintext: string;
}

const jwt = EXAMPLES.find((e) => e.id === "jwt");

export const PROMPTS: readonly Prompt[] = [
  { id: "base64", label: "Base64", message: "Decode this: TWVldCBtZSBhdCB0aGUgb2xkIGxpZ2h0aG91c2UgYXQgbWlkbmlnaHQ=", plaintext: "Meet me at the old lighthouse at midnight" },
  { id: "caesar", label: "A Caesar cipher", message: "I think this is a Caesar cipher: Wkh fduwrjudskhu klg wkh pds lq wkh oljkwkrxvh", plaintext: "The cartographer hid the map in the lighthouse" },
  // Base64 of ROT13
  { id: "flag", label: "A flag", message: "It’s a flag, and I think it starts with HTCE: VUdQUntnaDNfeTRnM2VmX2dodWFfMGFfNzBjfQ==", plaintext: "HTCE{tu3_l4t3rs_tuhn_0n_70p}" },
  { id: "jwt", label: "An access token", message: `What does this JWT say? ${jwt?.input ?? ""}`, preview: "What does this JWT say?", plaintext: jwt?.plaintext ?? "" },
  { id: "unknown", label: "Something unknown", message: "What is this? 54 68 65 20 74 72 61 69 6e 20 6c 65 61 76 65 73 20 61 74 20 6e 6f 6f 6e", plaintext: "The train leaves at noon" },
];
