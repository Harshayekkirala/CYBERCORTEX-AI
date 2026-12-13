# CyberCortex AI: IEEE conference paper

- **`CyberCortex_AI_IEEE_paper.pdf`**: 6-page PDF (IEEE two-column layout, rendered with headless Chrome)
- **`CyberCortex_AI_IEEE_paper.docx`**: Word version (US Letter, Times New Roman 10 pt, two 3.5" columns)
- **`CyberCortex_AI_paper_single_column.docx`**: same content in one column (12 pt, 1" margins, about 11 pages)
- `main.tex`: paper (IEEEtran, conference mode, two columns): the single source for all three formats
- `references.tex`: the 20 references (IEEE style, DOI links), included by `main.tex`
- `figures/`: figures used by the paper (vector PDF charts, 300 dpi PNGs)
- `cybercortex-paper-overleaf.zip`: everything above in one file, for Overleaf

## Compile

**Overleaf (easiest):** New Project → Upload Project → choose `cybercortex-paper-overleaf.zip`
→ Recompile. IEEEtran is built into Overleaf. Check that the PDF is 6 pages; if it runs over
or under, adjust the Discussion or the Case Study paragraph.

**Locally (TeX Live / MacTeX):** `pdflatex main && pdflatex main`

## Where the numbers come from

Every result is copied from the recorded evaluation runs in
`../cybercortex-ai-backend/data/evaluation/`:

| Paper element | Run |
|---|---|
| Table III, Figs. 2–3 | EVAL-20261030-065404-81A3 (held-out seeds 201–205) |
| Development-seed comparison | EVAL-20261030-065714-784A |
| Table IV, Fig. 5 | EVAL-CIC-20261030-065625-D997 |
| MSCAD paragraph | EVAL-MSCAD-20261030-065503-785D |
| Fig. 4 (case study) | demonstration dataset, seed 7 (illustrative only) |

Regenerate the figures with:
`cd ../cybercortex-ai-backend && .venv/bin/python scripts/make_paper_figures.py --paper ../research-paper/figures && .venv/bin/python scripts/make_architecture_figure.py ../research-paper/figures`

## References (all checked against Crossref; every DOI resolves at doi.org)

| # | Year | Venue | DOI | Cited in |
|---|---|---|---|---|
| 1 | 2022 | JAMA Health Forum | 10.1001/jamahealthforum.2022.4873 | Introduction |
| 2 | 2025 | JAMA Network Open | 10.1001/jamanetworkopen.2025.10180 | Introduction |
| 3 | 2025 | ACM Computing Surveys | 10.1145/3723158 | Introduction |
| 4 | 2025 | ACM TOSEM | 10.1145/3769676 | Introduction |
| 5 | 2024 | High-Confidence Computing | 10.1016/j.hcc.2024.100211 | Introduction |
| 6 | 2023 | IEEE TNSM | 10.1109/TNSM.2023.3282740 | Introduction |
| 7 | 2024 | Communications of the ACM | 10.1145/3643456 | Introduction (+ Discussion) |
| 8 | 2021 | IEEE TrustCom | 10.1109/TrustCom53373.2021.00106 | Related work |
| 9 | 2024 | Computers & Security | 10.1016/j.cose.2023.103583 | Related work |
| 10 | 2022 | ACM Computing Surveys | 10.1145/3539605 | Related work |
| 11 | 2024 | IEEE S&P | 10.1109/SP54263.2024.00005 | Related work |
| 12 | 2024 | IEEE S&P | 10.1109/SP54263.2024.00139 | Related work |
| 13 | 2023 | Knowledge and Information Systems | 10.1007/s10115-023-01860-3 | Related work |
| 14 | 2024 | Computers & Security | 10.1016/j.cose.2023.103524 | Related work |
| 15 | 2022 | IEEE Access | 10.1109/ACCESS.2022.3204171 | Related work |
| 16 | 2022 | IEEE Access | 10.1109/ACCESS.2022.3216617 | Related work |
| 17 | 2024 | IEEE/IFIP NOMS | 10.1109/NOMS59830.2024.10575541 | Related work |
| 18 | 2026 | NDSS | 10.14722/ndss.2026.240358 | Related work |
| 19 | 2021 | IEEE S&P Workshops | 10.1109/SPW53761.2021.00009 | Related work |
| 20 | 2022 | J. Intelligent & Fuzzy Systems | 10.3233/JIFS-213247 | Related work (+ Table I) |

Before submission, read at least the abstract of each paper yourself. The sentence describing
each one in Related Work is based on its title and abstract.

## Rebuilding the PDF and DOCX

Both are generated from `main.tex`, so edit the LaTeX and then rebuild:

```bash
python3 build/tex2json.py                                         # LaTeX -> build/paper.json
../cybercortex-ai-backend/.venv/bin/python build/render_equations.py   # equations -> build/eq/*.png
python3 build/build_pdf.py --optimise                             # -> CyberCortex_AI_IEEE_paper.pdf (places figures/tables to avoid gaps)
(cd build && node build_docx.js && node build_docx.js single)    # -> both .docx files
```

The PDF is an HTML rendering of the IEEE layout, not LaTeX output. For the camera-ready
submission, compile `main.tex` with IEEEtran (Overleaf) or use the DOCX in Word.
Equations appear as images in the DOCX; to edit one, retype it with Word's equation editor.
