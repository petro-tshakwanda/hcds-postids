# LaTeX sources of the article

`main.tex` inputs `numbers.tex`, `tab_*.tex`, `tables/*.tex`, `figs/*.png` and the author photos `bio/*.jpg`.
`numbers.tex`, `tables/` and `figs/` are written by `experiments/50_report.py` and `experiments/51_figures.py`
(`bash experiments/reproduce_all.sh report`).
No number in the text is typed by hand.

The IEEE Access class, logos and fonts are IEEE's and are not redistributed here. To compile:

1. Download the IEEE Access LaTeX template from the IEEE Access "Submission Guidelines" page
   (<https://ieeeaccess.ieee.org/authors/submission-guidelines/>, "Article templates").
2. Copy into this folder: `ieeeaccess.cls`, `IEEEtran.cls`, `IEEEtran.bst`, `spotcolor.sty`,
   `logo.png`, `notaglinelogo.png`, `bullet.png`, and every `t1*.fd`, `t1-*.map`, `t1-*.pfb`,
   `t1-*.tfm` font file.
3. `pdflatex main && pdflatex main` (TeX Live 2023 or later).

These template files are listed in `.gitignore` so that they are never committed.
