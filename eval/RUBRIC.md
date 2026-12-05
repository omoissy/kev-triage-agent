# Labeling rubric

Match labels and priority labels were written from this rubric before the
reported test run. The product does not import this file. Match labels follow
the NVD CPE rule in `src/kev_triage/cpe.py` (same vendor and product, version
inside the published range). Priority labels follow the clauses below, which
are not the scoring formula in `src/kev_triage/scoring.py`.

CVSS is the value stored in the pinned NVD excerpt (v3.1, else v3.0, else v4.0,
else v2). A missing EPSS is treated as 0 here. The formula instead imputes
EPSS 0.05 and CVSS 5.0. That difference is intentional.

## Match

- **Match** when any asset CPE (the asset or a listed component) has the same
  vendor and product as a vulnerable NVD `cpeMatch`, and the asset version is
  inside that match's range. `*` or `-` with no range means every version.
  Bounds use the comparator documented in `versioning.py`.
- **No match** when the vendor or product differs, including near misses
  (Laravel Ignition vs Ignition Gateway, FortiMail vs FortiOS, Office vs
  `office_2019`, EN2T vs ControlLogix CPU), or when the version is outside
  the range, including an exclusive end boundary.

## Priority, only if the pair matches

1. **Critical** if the CVE is in KEV, safety is high or severe, and exposure
   is plant, corporate, or external.
2. **Critical** if the CVE is in KEV, exposure is external, and criticality
   is high or critical.
3. **High** if the CVE is in KEV and neither critical clause applies.
4. **High** if it is not in KEV, CVSS is at least 9.0, EPSS is at least 0.1,
   and exposure is corporate or external.
5. **High** if it is not in KEV, safety is high or severe, CVSS is at least
   8.0, and exposure is not isolated.
6. **Medium** if CVSS is at least 7.0, or EPSS is at least 0.05, or exposure
   is external.
7. **Low** otherwise.

Non-matches have no priority. The dev split (`eval/dev.json`) was available
while the matcher was being written. The test split (`eval/test.json`) is the
number reported in the README. Weights in `scoring.py` were not adjusted to
raise priority accuracy on either split.
