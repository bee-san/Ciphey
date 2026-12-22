// The word lists Settings offers for one click, from SecLists
// (https://github.com/danielmiessler/SecLists). They come from a release, so a file that is
// renamed later is still there and the counts stay right. To add one, count its words as
// wordsOf in src/lib/settings.ts does, and keep it well under MAX_LIST_CHARS.

import type { GithubFile } from "./github";

interface CommonList {
  label: string;
  words: number;
  bytes: number;
  file: GithubFile;
}

const seclists = (label: string, path: string, words: number, bytes: number): CommonList => ({
  label,
  words,
  bytes,
  file: { url: `https://raw.githubusercontent.com/danielmiessler/SecLists/2026.2/${path}`, from: `danielmiessler/SecLists/${path}` },
});

export const COMMON_LISTS: readonly CommonList[] = [
  seclists("Most used passwords of 2025", "Passwords/Common-Credentials/2025-199_most_used_passwords.txt", 199, 1_838),
  seclists("Top 1,000 passwords", "Passwords/Common-Credentials/xato-net-10-million-passwords-1000.txt", 999, 7_399),
  seclists("Top 10,000 passwords", "Passwords/Common-Credentials/xato-net-10-million-passwords-10000.txt", 9_999, 76_497),
  seclists("Top 100,000 passwords", "Passwords/Common-Credentials/xato-net-10-million-passwords-100000.txt", 99_999, 781_879),
  seclists("Common usernames", "Usernames/top-usernames-shortlist.txt", 17, 112),
  seclists("Names", "Usernames/Names/names.txt", 10_735, 75_280),
];
