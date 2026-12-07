"""Write pep-env.yaml with the caller map built from deployed engine IDs (no hand-typed identities).

  python scripts/make_pep_env.py --harness EMAIL --orchestrator ID --change ID --access ID [--test-agent EMAIL]
"""
import argparse
import json

PREFIX = ("spiffe://agents.global.org-ORG_ID.system.id.goog/resources/aiplatform/projects/PROJECT_NUMBER"
          "/locations/europe-west2/reasoningEngines/")


def caller_map(harness, orchestrator, change, access, test_agent=None):
    m = {harness: "harness",
         PREFIX + orchestrator: ["orchestrator", "diagnostics", "comms"],
         PREFIX + change: "change", PREFIX + access: "access"}
    if test_agent:
        m[test_agent] = "diagnostics"
    return m


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    for k in ("harness", "orchestrator", "change", "access"):
        ap.add_argument("--" + k, required=True)
    ap.add_argument("--test-agent")
    a = ap.parse_args()
    cm = caller_map(a.harness, a.orchestrator, a.change, a.access, a.test_agent)
    open("pep-env.yaml", "w").write(
        "MANDATE_APP: mandate.pep_service:app\nMANDATE_SERVE_PEP: \"1\"\nMANDATE_PROFILE: full\n"
        "MANDATE_ESTATE_URL: https://mandate-estate-PROJECT_NUMBER.europe-west2.run.app\n"
        f"MANDATE_CALLER_MAP: '{json.dumps(cm)}'\n")
    print("wrote pep-env.yaml with", len(cm), "identities")
