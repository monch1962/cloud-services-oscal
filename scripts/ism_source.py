"""What the ISM control-implementation points at.

A published component-definition is read outside this repository, so its `source`
has to be an address a stranger can follow. `../data/ism/ISM_catalog.json` is a path
inside our clone: it resolves for us and for nobody else, which made the provenance
claim unverifiable in exactly the artefact that exists to carry it.

So `source` is the ACSC's published catalogue URL, and the vendored copy is recorded
as a prop on the control-implementation — machine-readable provenance the reader can
actually fetch, with a note of which local copy the requirements were derived from.

`is_ism()` accepts both forms because the corpora migrate independently: a
regenerated provider points at the URL, one that has not been regenerated still
points at the path, and the gate must not treat either as a different control source.
"""

PUBLISHED = "https://www.cyber.gov.au/ism/oscal"
VENDORED = "../data/ism/ISM_catalog.json"

def is_ism(source: object) -> bool:
    """True when this control-implementation is sourced from the ACSC ISM."""
    return str(source) in {PUBLISHED, VENDORED}
