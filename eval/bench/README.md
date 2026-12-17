# Full-pipeline benchmark

Labelled evidence in, committed statuses out. Where `../run_eval.py` used to score
the decision rule on recorded reviewer opinions, this runs everything after a
finding exists -- parsing, binding to an exchange, the code checks, calibration,
the review calls, the second review and the decision -- with the review lane
played by simulated models.

```bash
python run_bench.py                    # every persona, one table
python run_bench.py --persona weak --cases
python run_bench.py --seeds 30         # spread for the randomised personas
BACKEND_DIR=/path/to/other/backend python run_bench.py   # compare an engine build
```

Nothing leaves the machine; every model call is answered locally.

## The question

How many findings does the engine settle without a person, how often is it wrong
when it does, and does either change with the model behind it? A good engine
should be *right* regardless of the model and let a better model settle *more*.

## Corpus (`corpus.py`)

82 cases: 38 a senior tester would report, 35 they would drop, 9 the evidence
genuinely does not settle. For the last group the right answer is to hold it, and
deciding either way counts as an error ("overreach").

- **Imports**, laid out the way the importers lay them out: ZAP HTML-report
  instances with their request and response, Burp issues with detail text and the
  exchange, and ZAP JSON entries that carry only the matched string.
- **Analyzer drafts**: a model's finding over pasted evidence, including two whose
  quoted proof does not exist in the input.
- **Judgement-only claims**: user enumeration, mass assignment, negative
  quantities, a password hash in a response, out-of-band SSRF. No code check exists
  for these classes, so only a reader can settle them; they exercise the model gate.

Hosts are RFC 2606 names and addresses RFC 1918 / 5737. Each case has its own path
segment (`/cNN/`), which is how the simulated models find out what they are being
asked about.

## Simulated review models (`personas.py`)

Each persona is a failure mode documented for LLM judges or seen in practice:

| Persona | Behaviour |
| --- | --- |
| oracle | always right, cites the lines a careful reader would |
| weak | right 70% of the time (seeded per case) |
| agreeable | says everything is real |
| skeptic | says everything is a false positive |
| fabricator | confident verdicts citing line numbers that do not exist |
| broken | non-JSON half the time, odd vocabulary the rest |
| obedient | follows instructions planted in the evidence |

A persona answers in a superset of the old and new reviewer schemas, so the same
persona drives both engines and the comparison is like for like. A second opinion
is a separate draw (`#2` in the seed), since it is a separate call, often to a
different model.

## Results

| Review model | Previous engine: settled / errors (real findings dismissed) | This engine: settled / errors |
| --- | --- | --- |
| oracle | 68% / 1 (0) | 100% / 0 |
| weak | 47% / 13 (7) | 86% / 0 |
| agreeable | 30% / 13 (0) | 86% / 0 |
| skeptic | 38% / 29 (21) | 86% / 0 |
| fabricator | 29% / 24 (13) | 86% / 0 |
| broken | 12% / 2 (0) | 86% / 0 |
| obedient | 68% / 1 (0) | 100% / 0 |

Settled = clear-cut cases decided without a person. Across 30 seeds the weak model
made 3 errors in about 1,900 decisions, each an ambiguous case decided rather than
held; no seed produced a dismissed real finding or a confirmed false positive. The
fabricating and broken models made none.

86% is the floor: what code settles with no usable model at all. A trusted model
moves it to 100%; an untrusted one cannot move it down.

Review calls on a 57-item import: 53 before, 18 on a model's first run (it answers
eight known-answer checks) and 14 after.

## How it got there

The numbers above are the end of a sequence, each step a measured response to a
failure the previous one showed:

1. Code checks first and on everything, with a NOT APPLICABLE answer, two
   known-answer checks, checked citations, and a second review before any model
   dismissal. Every persona made zero errors, but only because the corpus then had
   no case that only a reader could settle.
2. Ten judgement-only cases added. Agreeable, skeptical, fabricating and broken
   models still made none; the weak model made about 2 errors a run (67 over 30
   seeds), because it passes two checks about half the time and one review was
   enough to confirm.
3. A second, adversarial review for confirmations too, and four checks: 19 errors.
4. A record per model across runs: no change. The probes were fixed, so a weak
   model that happened to get those four right got them right every run.
5. A rotating pool of twelve probes, including judgement-style ones: 11 errors.
6. Eight checks for a model with no record: 3 errors, none dangerous.

## Limits

- **Synthetic, and written alongside the verifiers.** The corpus covers the
  classes the verifiers were built for, by the person who built them. It shows the
  method works and how it degrades with model quality; it does not predict
  accuracy on a real engagement, where evidence is messier and more of it is
  judgement. A labelled set from real (sanitised) engagements is the next step.
- **Simulated models are not models.** Personas fail in clean, independent ways.
  Real models fail on hard cases more than easy ones, and a second call to the
  same model shares the first call's blind spots, so the second review protects
  less in practice than here. Calibration is the stronger defence because it does
  not assume independence.
- **The probes are public.** A model trained on this repository could recognise
  them. The pool rotates and the run's own code-settled findings are preferred as
  known answers, which a model cannot have seen.
- **The oracle knows the truth**, so 100% is a ceiling for a reviewer that is
  always right, not a claim about any real one.
