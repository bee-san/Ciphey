// The examples on the home page. They only fill in the box, so a visitor sees what goes in
// before what comes out. The encoded ones were made outside Ciphey (scripts/make-examples.py),
// and the end-to-end test runs every one.

export interface Example {
  id: string;
  label: string;
  input: string;
  /** What Ciphey should find in it, if it's encoded. */
  plaintext?: string;
  /** What the page should call it, if it's identified. */
  identity?: string;
}

export const EXAMPLES: readonly Example[] = [
  {
    id: "jwt",
    label: "An access token",
    input: "eyJhbGciOiJIUzI1NiJ9.eyJ1c2VyIjoic2FtIiwicm9sZSI6ImFkbWluIn0.c2lnbmF0dXJlLWdvZXMtaGVyZQ",
    plaintext: '{"user":"sam","role":"admin"}',
    identity: "JSON Web Token",
  },
  {
    id: "md5",
    label: "A hash",
    input: "5f4dcc3b5aa765d61d8327deb882cf99",
    plaintext: "password",
    identity: "MD5 hash",
  },
  {
    // The key AWS uses in its own documentation
    id: "aws",
    label: "A cloud access key",
    input: "AKIAIOSFODNN7EXAMPLE",
    identity: "Amazon Web Services Access Key",
  },
  {
    id: "ctf-flag",
    label: "Hidden CTF flag",
    input: "NjY2YzYxNjc3YjYzMzE3MDY4MzM3OTVmNzI3NTZlNzM1ZjMxNmU1Zjc5MzA3NTcyNWY2MjcyMzA3NzczMzM3Mjdk",
    plaintext: "flag{c1ph3y_runs_1n_y0ur_br0ws3r}",
  },
  {
    id: "morse",
    label: "Morse code",
    input: "-.-. .. .--. .... . -.-- / -.. . -.-. --- -.. . ... / -- --- .-. ... . / -.-. --- -.. . / .- ... / .-- . .-.. .-..",
    plaintext: "CIPHEY DECODES MORSE CODE AS WELL",
  },
  {
    id: "base64x3",
    label: "Three layers of Base64",
    input: "VVRKc2QyRkhWalZKU0VKc1dsZDRla2xIU21oWk1uTm5XbGhhYkdOdWEyZGlSMFkxV2xoSloySXlXV2RhVnpWcVlqSlNjR0p0WXowPQ==",
    plaintext: "Ciphey peels back every layer of encoding",
  },
];
