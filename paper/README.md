# paper/

IEEE conference-style skeleton for the RevoBench paper.

```
paper/
  main.tex              IEEEtran conference template; \input's each section
  references.bib        Bibliography; UNVERIFIED items are explicitly marked
  make_tables.py        Regenerates paper/tables/*.tex from experiments/results/
                        and docs/*.json
  sections/             One file per section (introduction, background, ...)
  tables/               Generated LaTeX tables (do not edit by hand)
```

## Building

The paper uses the IEEEtran document class (not installed by this repo) and
the `todonotes` package. On a TeX Live install:

```bash
# regenerate the \input tables from on-disk evidence
python paper/make_tables.py

# build the PDF
cd paper
pdflatex main
bibtex main
pdflatex main
pdflatex main
```

## Author-written sections

Four sections carry prose written by the tooling assistant and must be
reviewed / rewritten by the author in their own voice:

- `sections/background.tex`
- `sections/threat_model.tex` (bullet pattern, author to rewrite in their own 150 words)
- `sections/taxonomy.tex`
- `sections/method.tex`

Three sections are deliberately **outlines only**; the author writes them:

- `sections/introduction.tex`
- `sections/evaluation.tex` (the final `Discussion.` paragraph)
- `sections/conclusion.tex`

The AI-use disclosure (`sections/ai_disclosure.tex`) is a `\textbf{Placeholder: TBD.}`
until the author writes it.

## What depends on fresh data

Running `python paper/make_tables.py` regenerates every table. The figures
(`\includegraphics` in `sections/evaluation.tex`) come from
`experiments/results/plots/*.png` produced by `experiments/make_plots.py`.
