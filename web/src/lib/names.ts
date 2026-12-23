/**
 * Ciphey names some decoders in lower case (`caesar`, `atbash`) and writes Vigenère without
 * its accent; the page shows them as the README writes them. Other names pass through.
 */
const NAMES: Readonly<Record<string, string>> = {
  a1z26: "A1Z26",
  atbash: "Atbash",
  caesar: "Caesar",
  railfence: "Rail fence",
  rot18: "ROT18",
  rot47: "ROT47",
  simplesubstitution: "Simple substitution",
  Vigenere: "Vigenère",
  "Vigenere Autokey": "Vigenère autokey",
};

export function decoderName(name: string): string {
  return NAMES[name] ?? name;
}
