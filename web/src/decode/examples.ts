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
  },
  {
    // The key AWS uses in its own documentation
    id: "aws",
    label: "A cloud access key",
    input: "AKIAIOSFODNN7EXAMPLE",
    identity: "Amazon Web Services Access Key",
  },
  {
    // Made up, in the form of Google's API keys. Scanners report the one in Google's documentation
    id: "gcp",
    label: "A Google Cloud key",
    input: "AIza" + "SyEXAMPLE-KEY-THAT-OPENS-NOTHING-00",
    identity: "Google Cloud Platform API Key",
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
  {
    id: "base64x5",
    label: "Five layers of Base64",
    input: "VmxaamVGSXlWbk5qUmxaWVZrVktTMVZxU2pST2JFNVdXWHBHYTJKV1NrVlZWekUwWVZkS1ZrNVVWbUZXYldoRVZGVmtSMWRGT1ZsV2F6RlNUVVZ2ZUZkWGNFOVZiRzk0WTBac1dHSllhSEJaVmxaTFpFWnNWMkZIUm1sU1YzaEtWbGMxUTJGV1dYaFhhbHBVVmxkTk1WUlhlSGRYVms1VlRVUXdQUT09",
    plaintext: "Base64 is not encryption, not even five times over",
  },
  {
    // Braille, as hex, compressed with zlib, as emoji (Base100), as Base32
    id: "chain",
    label: "Five different encodings",
    input:
      "6CPZDHHQT6IYL4E7SGT7BH4RUPYJ7ENB6CPZBMHQT6ILZ4E7SGA7BH4QXDYJ7EF26CPZBPHQT6IYJ4E7SGEPBH4QVDYJ7EM56CPZDMHQT6IYX4E7SGUPBH4RRPYJ7ENL6CPZDBXQT6IYD4E7SGG7BH4RWHYJ7EFG6CPZDL7QT6IYZ4E7SGDPBH4RR3YJ7EFN6CPZBPHQT6IYP4E7SCTPBH4QXDYJ7ENF6CPZDH7QT6I2J4E7SGGPBH4RTDYJ7ENQ6CPZDD7QT6I2J4E7SCTPBH4QVHYJ7ENJ6CPZDGHQT6IKP4E7SGQ7BH4RTPYJ7EF66CPZBKXQT6IY34E7SC67BH4RVXYJ7EFO6CPZDEPQT6IK34E7SGR7BH4RQDYJ7EFC6CPZDIXQT6IKV4E7SGX7BH4RRXYJ7EFK6CPZDJPQT6I2N4E7SGEPBH4RVHYJ7EFL6CPZDMPQT6I2B4E7SGYPBH4RT3YJ7ENQ6CPZBL7QT6ILT4E7SCWPBH4QX7YJ7EMC6CPZDJPQT6ILV4E7SGVPBH4RU7YJ7EMH6CPZDHPQT6IKT4E7SGI7BH4RVPYJ7EFG6CPZDKPQT6IL34E7SC47BH4RWHYJ7EMD6CPZDJXQT6I2X4E7SC67BH4QVPYJ7EFQ6CPZDMHQT6IZX4E7SGSPBH4RRDYJ7ENM6CPZBLHQT6IZ74E7SGE7BH4RQPYJ7EF46CPZBKXQT6IYP4E7SGQ7BH4RR7YJ7EMQ6CPZDCPQT6I234E7SGF7BH4RU7YJ7EFI6CPZDEHQT6I2T4E7SGWPBH4QXDYJ7EF26CPZBKXQT6I2B4E7SCU7BH4RWHYJ7EMJ6CPZBIXQT6IYP4E7SGNPBH4RUTYJ7EMC6CPZDBY=",
    plaintext: "not even emoji and braille could hide this sentence for long",
  },
];
