#!/usr/bin/env python3
"""Breaks the code one way at a time, and shows that the proofs refuse each fault.

    tools/break_proofs.py FOLDER [PACKAGE...]

copies the repository to FOLDER, which has to be beside this one, where the copy finds its
siblings. There it makes each change below, asks Rattle for the goals that are left open,
and takes the change back. Each fault could make a call panic or run forever, so each has
to leave a goal open. That the build just fails isn't enough. The harmless changes at the
end look alike, but another check makes up for them, so they have to be accepted.

PACKAGE is one such as `quic_wire` or `quic`. Without any, all are tried. `BAZEL` can name
another program than `bazel`. A `user.bazelrc` is copied with the rest.
"""

import os
import re
import shutil
import subprocess
import sys

# The package, the file, what goes wrong, and what is replaced by what.
FAULTS = [
    ("quic_wire", "cid.rs", "a slice past the end", [
        ("self.bytes.get(..length).unwrap_or(&[])", "&self.bytes[..length]")]),
    ("quic_wire", "varint.rs", "a slice past the end", [
        ("let (number, rest) = bytes.split_at_checked(size)?;", "let (number, rest) = bytes.split_at(size);")]),
    ("quic_wire", "frame.rs", "an underflow", [
        ("let mut smallest = largest.checked_sub(first)?;", "let mut smallest = largest - first;")]),
    ("quic_wire", "frame.rs", "a loop without an end", [
        ("    for _ in 0..count {\n        let (gap, rest) = read_varint(left)?;",
         "    loop {\n        let (gap, rest) = read_varint(left)?;")]),
    ("quic_wire", "header.rs", "an underflow", [
        ("            let length = rest.len().checked_sub(16)?;", "            let length = rest.len() - 16;")]),
    ("quic_crypto", "keys.rs", "an underflow", [
        ("let text_length = rest.len().checked_sub(16)?;", "let text_length = rest.len() - 16;")]),
    ("quic_crypto", "keys.rs", "a slice past the end", [
        ("    let part = bytes.get(start..end)?;", "    let part = &bytes[start..end];")]),
    ("quic", "connection.rs", "an overflow", [
        ("self.bytes_received = self.bytes_received.saturating_add(datagram.len() as u64);",
         "self.bytes_received += datagram.len() as u64;")]),
    ("quic", "connection.rs", "an overflow", [
        ("self.consumed_total = self.consumed_total.saturating_add(count);", "self.consumed_total += count;")]),
    ("quic", "stream.rs", "an underflow", [
        ("self.recv.highest().saturating_sub(self.consumed)", "self.recv.highest() - self.consumed")]),
    ("quic", "incoming.rs", "an overflow", [
        ("offset.checked_add(size as u64)", "Some(offset + size as u64)")]),
    ("quic", "endpoint.rs", "an underflow", [
        ("        let length = token.len().checked_sub(16)?;\n        let (body, tag) = token.split_at_checked(length)?;",
         "        let length = token.len() - 16;\n        let (body, tag) = token.split_at_checked(length)?;")]),
    ("quic", "outgoing.rs", "an underflow", [
        ("self.data.len().saturating_sub(self.gone)", "self.data.len() - self.gone")]),
    ("p2p_quic", "connection.rs", "an index past the end", [
        ("                let protocol = match known.get(place) {\n                    Some(protocol) => protocol.clone(),\n                    None => Vec::new(),\n                };",
         "                let protocol = known[place].clone();")]),
    ("p2p_quic", "connection.rs", "an underflow", [
        (".consumed(id, data.len().saturating_sub(rest.len()));", ".consumed(id, data.len() - rest.len());")]),
]

HARMLESS = [
    ("quic_crypto", "keys.rs", "the mask has five bytes, and at most four follow the first", [
        ("*byte ^= *mask.get(i.checked_add(1)?)?;", "*byte ^= mask[i + 1];")]),
    ("p2p_quic", "connection.rs", "an alert is a byte, and 0x100 more is far from the top", [
        ("codes::CRYPTO_ERROR.saturating_add(alert as u64)", "codes::CRYPTO_ERROR + alert as u64")]),
]


def open_goals(folder, package):
    """Whether Rattle refuses the package, and the goals that it leaves open."""
    target = "//crates/%s:%s.dev" % (package, package)
    command = [os.environ.get("BAZEL", "bazel"), "run", "--color=no", "--curses=no"]
    result = subprocess.run(
        command + [target], cwd=folder, capture_output=True, text=True, check=False
    )
    text = result.stdout + result.stderr
    return result.returncode != 0, re.findall(r"^    goal (\S+?)(?:, line \d+)? :", text, re.M)


def main():
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    folder = os.path.abspath(sys.argv[1])
    if os.path.dirname(folder) != os.path.dirname(here) or folder == here:
        sys.exit("FOLDER has to be beside " + here)
    if os.path.exists(folder):
        sys.exit(folder + " exists already")
    chosen = sys.argv[2:]
    skipped = shutil.ignore_patterns("target", "target-*", ".git", "bazel-*")
    shutil.copytree(here, folder, ignore=skipped)
    wrong = tried = 0
    for package in sorted({change[0] for change in FAULTS + HARMLESS}):
        if (not chosen or package in chosen) and open_goals(folder, package)[0]:
            wrong += 1
            print("WRONG %s has no proof even without a change" % package, flush=True)
    for changes, is_harmless in ((FAULTS, False), (HARMLESS, True)):
        for package, file, what, replacements in changes:
            if chosen and package not in chosen:
                continue
            path = os.path.join(folder, "crates", package, "src", file)
            with open(path, encoding="utf-8") as source:
                original = source.read()
            text = original
            for old, new in replacements:
                if old not in text:
                    sys.exit("%s/%s has no longer: %s" % (package, file, old))
                text = text.replace(old, new)
            with open(path, "w", encoding="utf-8") as out:
                out.write(text)
            refused, goals = open_goals(folder, package)
            with open(path, "w", encoding="utf-8") as out:
                out.write(original)
            is_right = not refused if is_harmless else refused and bool(goals)
            tried += 1
            wrong += not is_right
            found = ", ".join(goals[:3]) or ("refused without a goal" if refused else "accepted")
            print("%s %s/%s: %s (%s)" % ("ok   " if is_right else "WRONG", package, file, what, found), flush=True)
    print("%d changes, %d wrong" % (tried, wrong))
    sys.exit(wrong > 0)


if __name__ == "__main__":
    main()
