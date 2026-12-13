# Before submitting to IEEE Access: author checklist

Mapped to the IEEE Access submission checklist
(<https://ieeeaccess.ieee.org/authors/submission-guidelines/#submission-checklist>). Items printed in
**red** in the PDF (`\authorcheck{...}`) must be completed by the authors; remove the macro's red
colour (`\renewcommand{\authorcheck}[1]{#1}`) only after every item is resolved.

## A. Already satisfied by this version

| IEEE Access item | Status |
|---|---|
| IEEE Access template, LaTeX source and PDF supplied, each ≤ 40 MB | `paper/` + template files; PDF ≈ 1.0 MB |
| Under 20 pages | 18 pages (with five biographies) |
| Manuscript type | Research Article |
| 3–10 keywords | 9 keywords |
| Every abbreviation defined at first use in the body, even if defined in the abstract | checked; full list in Table 1 (Abbreviations and Acronyms) |
| Symbols defined | Table 3 (Notation) lists every symbol with its definition |
| Figures and tables cited in order; all figures readable at column width | yes; figures at 400 dpi |
| All references cited in numerical order, no retracted reference | ordered by first citation; DOIs resolved (Retraction Watch check: see C.6) |
| Data/code availability | Data and Code Availability section + public repository |
| No "Lena" image | none used; corpora screened by file name |
| AI-generated text disclosed in the Acknowledgment, naming the system and the sections | done |

## B. Steps only the authors can take

1. **Affiliations**: done (five authors, numbered by first appearance; Kasereka and Mulenda share affiliation 3). The University of Indianapolis address (affiliation 4) still has no postcode. Petro M. Tshakwanda and Harsh Kumar are listed as Senior Members, IEEE; confirm that no other author holds an IEEE grade.
2. **Funding**: done ("This work received no external funding.").
3. **Biographies and photos**: done for all five authors (`paper/bio/*.jpg`, metadata removed). Several biographies give degrees without years (Tshakwanda, Kasereka's M.Sc. degrees, Kumar, Mulenda); IEEE style asks for the year of each degree. Mukinayi's photo was cropped to portrait format; the Kasereka photo is 300 × 375 px (300 dpi at 1 in, enough). At the final stage upload each photo as a separate file.
4. **AI-use disclosure** (Acknowledgment): adjust the draft to your actual use. IEEE requires naming the AI system and citing the sections it affected.
5. **ORCID iD** of the submitting author (required in ScholarOne); recommended for all authors.
6. **Grammar**: run the IEEE Author Center grammar checker (Writefull, free for IEEE authors) on the final text.
7. **Retraction check**: run the reference list through a retraction database (Retraction Watch / Crossref) once more just before submission.
8. **Check the propositions** (capacity bound, composition properties) and their proofs yourselves.
9. **Engine rule sets**: the engine results used the rule sets bundled with the engines' sources (the build machine could not reach snort.org, Emerging Threats or ClamAV mirrors; ClamAV is reported n/a). With network access, rebuild with `make image`, run `bash experiments/reproduce_all.sh pcaps engines live tls report`, recompile; every number updates automatically. Then adjust the sentence on rule sets and the threats paragraph.
10. **Hardware line**: timings come from a 2-vCPU cloud VM; update if you re-run them.
11. **References**: confirm details of the 2026 references (Dung; Cerasuolo *et al.*; Wardana *et al.*; Elangovan *et al.*) on the publisher pages.
12. **Figures for production**: at the final stage, upload each figure as a separate file named after the first author (`mukin1.pdf`, `mukin2.png`, …): `fig_architecture.pdf`, `figs/*.png`.
13. **Supplementary material** (optional): the reproduction guide (`docs/REPRODUCE.md`) may be uploaded as a PDF; a video, if any, ≤ 100 MB.
14. **Reviewers**: ScholarOne asks for suggested and, optionally, opposed reviewers; prepare names, institutions and e-mails without conflicts of interest.
15. **Cover letter**: state novelty (capacity-bounded adjudication, two-wave frozen confirmation, TLS evaluation) and that the work is not under review elsewhere.
16. **Post hoc rules**: v2.1c is post hoc; v2.2.1 was defined post hoc after wave 2 and is the FINAL policy, frozen on 2026-12-12 before wave 3. Keep that wording if you edit the results.
17. **Switches**: `\fullrules` and `\wavethree` (in `paper/numbers_v23.tex`) are set by `50b_report_v23.py`; never set them by hand.
18. **Supplementary PDF**: build `paper/supp.tex` after `main.tex` (it refers to the main labels) and upload it as supplementary material.

## C. Repository

1. Publish the repository and the paper page following `docs/GITHUB_PUBLISHING.md`.
2. Check from a clean machine: `git clone`, `make image`, `make shell`, `python3 -m pytest -q tests` (74 passed), `make smoke`.
3. Optional: Zenodo DOI for the release; put it in `CITATION.cff` and in the article.
