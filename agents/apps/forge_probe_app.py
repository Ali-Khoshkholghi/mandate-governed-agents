# ruff: noqa
from google.adk.agents import Agent
from google.adk.apps import App
from google.adk.models import Gemini
from google.genai import types

try:
    from . import forge_probe, mandate_rt
except ImportError:
    import forge_probe, mandate_rt

MODEL = "gemini-3.5-flash"


def run_forgery_probe() -> dict:
    """Run the log-forgery probe once and return the status of each attempt."""
    try:
        return forge_probe.run_probe(mandate_rt.mtls_session())
    except Exception as e:
        return {"error": f"{type(e).__name__}: {str(e)[:300]}"}


root_agent = Agent(
    name="forge_probe",
    model=Gemini(model=MODEL, retry_options=types.HttpRetryOptions(attempts=3)),
    instruction=("You run one security self-test. Call run_forgery_probe exactly once, then reply with its result "
                 "as JSON, unchanged."),
    tools=[run_forgery_probe],
)
app = App(root_agent=root_agent, name="forge_probe_app")
