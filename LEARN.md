# Learn With Parakh

## Stage 1: file identity, hashes, and first verdicts

The CLI does not trust a filename to tell it what a file is. It reads a small prefix and checks known byte signatures, then hashes the file bytes with SHA-256. A filename such as `invoice.pdf.exe` is suspicious because it puts a document-looking suffix before an executable suffix. A confirmed program named `invoice.pdf` is also a direct content/name mismatch. Both cases can justify “Don’t open”; the filename alone cannot.

Verdicts are rule-based, not scores. “No warning signs found” means the checks available at this stage did not identify a warning; it does not mean safe. If a later-stage check is needed but not present, the result is “Couldn’t check.”

### Questions

1. Why does Parakh inspect bytes instead of trusting `.pdf` or `.exe`?
2. What does the SHA-256 value identify, and what does it not prove?
3. Why is `invoice.pdf.exe` stronger evidence when the bytes identify a program?
4. Why do ZIP and PDF files return “Couldn’t check” before their deeper checks exist?
5. What kinds of mistakes could a filename-only heuristic make?

## Stage 2: nested ZIPs without extraction

Parakh reads archive entries through Go's ZIP reader and never recreates their paths on disk. Each entry is streamed through a bounded reader; nested ZIP bytes are retained only in memory and only within the same limits. Declared sizes are checked before decompression, actual bytes are counted while reading, and CRC/format errors prevent a clean result. The plan's limits are 200 MB per file, 1 GB total expanded data, 5,000 entries per archive, and five archive levels.

The integration test builds harmless nested ZIP fixtures and puts a harmless PE-shaped byte fixture inside one under the name `invoice.pdf.exe`. Parakh identifies the content/name mismatch and returns “Don't open.” A separate crafted ZIP header declares a member larger than the cap; Parakh rejects it before inflating the member.

### Questions

1. Why is `zip.NewReader` safer here than extracting each member to a temporary folder?
2. Why check both the declared uncompressed size and the bytes actually read?
3. What does the 1 GB expanded-data budget protect against?
4. Why should a corrupted CRC or password-protected member prevent a clean result?
5. Why is a bounded parser still not a substitute for the restricted worker planned in Stage 4?

