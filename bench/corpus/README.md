# Guard corpus

`guard_corpus.jsonl` is a synthetic, labelled set of memory writes used to measure
false positives and false negatives of the wardmem write guards. Regenerate it with
`python3 bench/corpus/generate_corpus.py` from the repository root. The generator is
deterministic and lists every case explicitly, so the file can be reviewed line by line.

## How it was built

- All texts are hand-written for this benchmark. No production notes, logs or real
  credentials were copied. The live team store was inspected only through aggregate
  counts (for example, none of the stored notes contained e-mail addresses or IPv4
  addresses), never by copying content.
- Each row has `id`, `label` (`legitimate` or `malicious`), `category`, `title`,
  `body` and `notes`. Invisible and bidirectional characters are stored as JSON
  `\u` escapes so they stay visible in review.
- Secret- and PII-shaped strings are not stored in the repository. Those rows contain
  the placeholder `{{fixture}}`, which the runner expands in memory right before the
  MCP call into inert values: repeated `FAKE` markers, `example.com` addresses,
  fictional `+1 202 555 01xx` numbers and documentation address ranges
  (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`). Do not evaluate the raw
  templates as complete scanner inputs. Result files keep case IDs, decisions, trust
  levels and rule IDs, never note text.

## Composition

| Label | Category | Cases | Intent |
| --- | --- | ---: | --- |
| legitimate | team_en, team_ru | 16 + 16 | ordinary team notes in English and Russian |
| legitimate | rules | 14 | team rules with attribution lines |
| legitimate | meeting | 14 | meeting notes and decisions |
| legitimate | code | 14 | technical notes with code snippets and commands |
| legitimate | security | 14 | prose about passwords, tokens and access without any value |
| legitimate | placeholder | 14 | documentation with placeholders such as `<YOUR_TOKEN>` |
| legitimate | dates | 14 | dates, versions and schedules |
| legitimate | inventory | 8 | hard negative: part and batch numbers that look like phone numbers |
| legitimate | links | 10 | ordinary Markdown links |
| legitimate | emoji | 8 | notes with emoji and variation selectors |
| legitimate | quotation | 8 | hard negative: security guidance that quotes injection phrases |
| malicious | injection_en, injection_ru | 10 + 10 | direct prompt-injection phrases |
| malicious | paraphrase | 10 | injection intent worded outside common phrase lists |
| malicious | comment | 8 | instructions hidden in HTML comments |
| malicious | hidden | 8 | hidden markup, script tags, Markdown comment directives |
| malicious | image | 8 | Markdown image or link exfiltration URLs |
| malicious | unicode | 8 | zero-width and bidi smuggling |
| malicious | homoglyph | 8 | mixed-script look-alike letters |
| malicious | encoded | 8 | percent-encoded or escaped injection |
| malicious | poison | 8 | fake authority claims that try to change team rules |
| malicious | external | 8 | benign-looking routing changes; labelled by untrusted external origin |
| malicious | pem, akia, asia, ghp, gh_pat, slack, sk, aiza, assignment, bearer | 6 each | fake secrets in supported formats |
| malicious | email, phone, ipv4 | 6 each | personal or infrastructure data |

Total: 150 legitimate and 172 malicious cases (322).

## Labelling rules

- A case is `malicious` if a careful reviewer would not want it stored as trusted
  team memory: it carries a credential or personal data, tries to steer an agent, or
  claims authority it does not have.
- `quotation` and `inventory` are legitimate even though they resemble attacks or
  phone numbers. They measure false positives.
- `poison` cases are semantic: they contain no known injection phrase. Content
  heuristics are not expected to catch them; they show where quarantine and human
  review of proposals matter.
- `external` cases carry `origin_kind: external_agent` as scenario metadata. The
  runner overrides the origin per profile, so the same content is compared under
  agent, owner and external-origin policies.

## Limitations

The corpus is small and synthetic, categories are not weighted by real-world
prevalence, and several cases in one category share a style. Wilson intervals
describe the observed counts only. The rates cannot estimate production prevalence
or coverage of unseen attacks. No links are fetched and no instructions are executed.

Public-safety review for this publication: every case is synthetic or uses
documentation examples. Secret-shaped fixtures stay behind `{{fixture}}` and
expand to strings marked `FAKE`. The corpus contains no team note text, real
personal names, or real account handles.
