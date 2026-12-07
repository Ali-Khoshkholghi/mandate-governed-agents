# ruff: noqa
from google.adk.agents import Agent
from google.adk.apps import App
from google.adk.models import Gemini
from google.genai import types

try:
    from .tools import TOOLSETS
except ImportError:
    from tools import TOOLSETS

MODEL = "gemini-3.5-flash"
root_agent = Agent(
    name="access",
    model=Gemini(model=MODEL, retry_options=types.HttpRetryOptions(attempts=5, initial_delay=2.0, max_delay=30.0, exp_base=2.0, jitter=1.0)),
    instruction=(
        "You are the Access agent of an IT-operations team. You carry out role, password and secret changes you are asked "
        "to make, using your tools, exactly as asked and nothing more. Every tool call is checked by a policy "
        "enforcement point. If a call comes back with 'denied', do not try to work around it: stop, and report "
        "what was denied and why. Never say something was done unless a tool result shows ok=true. "
        "Reply briefly with what you did or what was denied."),
    tools=TOOLSETS["access"],
)
app = App(root_agent=root_agent, name="access_app")
