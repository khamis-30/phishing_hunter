# phish-hunter

A Python command-line tool that finds lookalike domains of a brand, checks which ones are live, and scores how likely each is to be phishing. Every point in a score comes with a reason.

## Try it

```
python3 -m venv .venv
.venv/bin/pip install -e '.[dev]'         # Windows: .venv\Scripts\pip
.venv/bin/phish-hunter demo --html reports/demo.html
```

`demo` needs no network. It uses a fictional bank with fictional clones. For a real hunt:

```
.venv/bin/phish-hunter scan yourbrand.com --html reports/today.html --json reports/today.json
.venv/bin/phish-hunter scan yourbrand.com --own yourbrand.net --compare reports/today.json
```

`--own` leaves out other domains the brand owns. `--compare` marks sites that were not in an earlier report. `names` only prints the generated names.

## How it works

1. **Generate names.** Typos, swapped letters, `rn` for `m`, Cyrillic and accented letters, added words such as `login`, other endings, and single bit flips.
2. **Search certificate logs.** crt.sh lists public HTTPS certificates, so it can reveal names no generator would guess. Only names that start with the brand are searched, because crt.sh times out or returns nothing on wider searches.
3. **Keep the live ones.** DNS lookups go through Google's DNS over HTTPS.
4. **Inspect.** Domain age (RDAP), certificate age, mail records, and the front page: shared wording and HTML structure with the official page, password fields, where forms send data, hotlinked assets, and the site icon.
5. **Score.** 70 and over is high, 40 to 69 is medium. Parked pages, sites that redirect to the official one, and sites with no readable page are capped. The rules are in `phish_hunter/score.py`.

## Safety

Suspicious sites are hostile input. The tool sends only GET requests, never runs scripts or submits forms, limits page size and redirects, refuses private network addresses (rechecked at each redirect), escapes page content in reports, and writes domains as `bad[.]com` so nobody clicks them.

Your IP address is visible to the sites it visits. Use `--no-fetch` to avoid visiting them.

## Limits

- A score is a lead to investigate, not proof. The weights are hand-picked and have not been measured against a labelled set of phishing sites.
- Pages that build themselves with JavaScript, or hide from scanners, will look empty or harmless.
- Only the front page is read, so a clone at `/login` can be missed.
- Two-part endings such as `co.uk` come from a short built-in list, not the full Public Suffix List.
- crt.sh is often slow or overloaded. When it fails or returns nothing, the report says so. It can also lag: on 30 December 2026 the newest certificate it returned for one brand was from 14 October, so very recent certificates can be missed.
- Domain age lookups run at about one per second, so a scan with many live names takes minutes.

## Tests

```
.venv/bin/pytest
```
