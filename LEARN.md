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

