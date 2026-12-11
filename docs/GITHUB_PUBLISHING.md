# Publishing the repository and the paper page on GitHub

Target: <https://github.com/petro-tshakwanda/hcds-postids> (code) and
<https://petro-tshakwanda.github.io/hcds-postids/> (paper page, served by GitHub Pages from `docs/`).

Everything below is done by the account owner (`petro-tshakwanda`) on their own computer.
Never paste a password or token into a file of this repository.

---

## 1. One-time setup on your computer  [your terminal]

```bash
git --version                      # any recent git
git config --global user.name  "Petro M. Tshakwanda"
git config --global user.email "pmushidi@unm.edu"
```

Authentication, one of:

- **GitHub CLI (simplest):** install from <https://cli.github.com>, then `gh auth login`
  (choose GitHub.com → HTTPS → log in with a web browser).
- **HTTPS + personal access token:** create a *fine-grained* token at
  <https://github.com/settings/tokens?type=beta> with *Contents: Read and write* and *Pages: Read and
  write* for the repository; git asks for it as the password on the first push.
- **SSH:** `ssh-keygen -t ed25519`, add `~/.ssh/id_ed25519.pub` at <https://github.com/settings/keys>,
  and use the `git@github.com:` remote below.

## 2. Create the empty repository  [browser, or CLI]

Browser: open <https://github.com/new>

| Field | Value |
|---|---|
| Owner | `petro-tshakwanda` |
| Repository name | `hcds-postids` |
| Description | Capacity-bounded structural adjudication of post-terminal appends (IEEE Access) — code, manifests and reproduction |
| Visibility | **Public** (reviewers and readers must reach it) |
| Initialize | leave **unchecked**: no README, no .gitignore, no licence (the package has its own) |

Or with the CLI:

```bash
gh repo create petro-tshakwanda/hcds-postids --public \
  --description "Capacity-bounded structural adjudication of post-terminal appends (IEEE Access): code and reproduction"
```

## 3. Push the package  [your terminal]

Unzip `hcds-postids.zip`; it already is a git repository with its history and the tags `v2.0.1`
and `v2.2.0`.

```bash
unzip hcds-postids.zip && cd hcds-postids
git status                         # "nothing to commit, working tree clean"
git log --oneline --decorate | head -3
git branch -M main
git remote add origin https://github.com/petro-tshakwanda/hcds-postids.git
#   (SSH instead: git remote add origin git@github.com:petro-tshakwanda/hcds-postids.git)
git push -u origin main
git push origin --tags             # v2.0.1 and v2.2.0
```

If `git remote add` says *remote origin already exists*:
`git remote set-url origin https://github.com/petro-tshakwanda/hcds-postids.git`.

Check on <https://github.com/petro-tshakwanda/hcds-postids>: the README renders, and
`manifests/` (corpus indexes, cohorts, object locks, ~30 MB) and `results/campaign/` are present.
No single file exceeds GitHub's 100 MB limit, so Git LFS is not needed.

## 4. Turn on the paper page (GitHub Pages)  [browser]

The page is `docs/index.md` (title, authors, abstract, links, figures, BibTeX) with the theme in
`docs/_config.yml`.

1. Repository → **Settings** → **Pages**.
2. *Build and deployment* → Source: **Deploy from a branch**.
3. Branch: **main**, folder: **/docs** → **Save**.
4. After 1–2 minutes the page is live at <https://petro-tshakwanda.github.io/hcds-postids/>
   (the *Actions* tab shows the "pages build and deployment" run).

CLI equivalent:

```bash
gh api -X POST repos/petro-tshakwanda/hcds-postids/pages \
  -f "source[branch]=main" -f "source[path]=/docs"
```

Then, on the repository's main page, click the gear next to **About** and set *Website* to the
page URL, and *Topics* to `intrusion-detection steganography file-format network-security
reproducibility ieee-access`.

## 5. Create the release  [browser, or CLI]

```bash
gh release create v2.2.0 \
  --title "HCD-S v2.2.0 — IEEE Access submission" \
  --notes-file docs/RELEASE_NOTES_v2.2.0.md \
  docs/assets/hcds-postids-article.pdf#"Article (submitted version, PDF)"
```

Browser: **Releases** → **Draft a new release** → tag `v2.2.0` → title as above → paste
`docs/RELEASE_NOTES_v2.2.0.md` → attach `docs/assets/hcds-postids-article.pdf` → **Publish release**.

> Preprint note: IEEE allows authors to post the *submitted* version of an article on a personal
> or public server, with the IEEE notice once accepted. After acceptance, replace the PDF with the
> accepted version and add the IEEE copyright line and the DOI, as the IEEE author posting policy
> asks (<https://journals.ieeeauthorcenter.ieee.org/become-an-ieee-journal-author/publishing-ethics/guidelines-and-policies/post-publication-policies/>).

## 6. Optional: a citable DOI (Zenodo)  [browser]

1. Sign in at <https://zenodo.org> with GitHub → **GitHub** tab → switch on
   `petro-tshakwanda/hcds-postids`.
2. Publish a **new** release (e.g. `v2.2.1-doi`; Zenodo archives only releases made after it is
   switched on).
3. Put the DOI badge in `README.md`, the DOI in `CITATION.cff` (`doi:`) and in the article's
   *Data and Code Availability* section.

## 7. Later updates

```bash
git add -A && git commit -m "Describe the change"
git push
# for a new version of the article:
git tag -a v2.2.1 -m "..." && git push origin v2.2.1 && gh release create v2.2.1 ...
```

The Pages site rebuilds by itself after every push that touches `docs/`.

## 8. Before you tell reviewers about the repository

- [ ] The repository is **public** and the README renders.
- [ ] `git clone` into an empty folder, then `make image && make shell` and
      `python3 -m pytest -q tests` (74 passed) work on a clean machine.
- [ ] The paper page opens and its links (PDF, code, reproduction guide) work.
- [ ] The release `v2.2.0` carries the PDF and the tag matches the article's Data and Code
      Availability statement.
- [ ] IEEE Access double-anonymity does not apply (single-anonymous review), so the repository may
      name the authors.
