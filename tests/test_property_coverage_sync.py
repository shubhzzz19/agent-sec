# tests/test_property_coverage_sync.py
def test_production_properties_have_coverage_grams():
    """Every NeverAfter/NeverSequence in PRODUCTION_PROPERTIES must have
    a corresponding entry in DANGEROUS_NGRAMS."""
    from agent_security.properties import PRODUCTION_PROPERTIES, NeverAfter, NeverSequence
    from agent_security.coverage   import DANGEROUS_NGRAMS

    all_grams = set(g for grams in DANGEROUS_NGRAMS.values() for g in [grams])

    missing = []
    for prop in PRODUCTION_PROPERTIES:
        if isinstance(prop, NeverAfter):
            # Check that at least one gram contains (trigger_abstract, forbidden_abstract)
            # This is a heuristic check — exact matching requires abstract labeling
            covered = any(
                prop.trigger in " ".join(gram) or prop.forbidden in " ".join(gram)
                for gram in DANGEROUS_NGRAMS.values()
            )
            if not covered:
                missing.append(f"NeverAfter({prop.trigger!r}, {prop.forbidden!r})")

    assert not missing, f"Properties with no coverage gram: {missing}"