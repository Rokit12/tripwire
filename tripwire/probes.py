"""Held-out relevance probes: each asked as the agents ask today (keywords) and as a plain question.
They are never used to choose fixes in the self-learning loop (mekokit/learning.py)."""
from mekokit.learning import Probe

DP = "tripwire-patterns"
# datapacks whose real agent searches the self-learning loop works through
LEARN_DPS = ['tripwire-patterns']
PROBES = [
    Probe('What are the steps of an account takeover?', 'ATO kill chain steps', DP, 'Kill chain|foothold|probing'),
    Probe('When should the guardian require a step-up instead of allowing an action?', 'step-up response verification', DP, 'step-up'),
    Probe('When should an action be blocked outright?', 'block response confirmed pattern', DP, 'block'),
    Probe('Should we block a customer just because they got a new phone or are travelling?', 'new phone travel guardrail', DP, 'new phone|travel'),
    Probe('Which attacker network is linked to device enrolments in confirmed takeovers?', 'CONFIRMED ATTACK PATTERN device_enrolled', DP, 'CONFIRMED ATTACK PATTERN|net:'),
    Probe('What support-call wording do SIM swappers use?', 'CONFIRMED ATTACK PATTERN script support change_phone', DP, 'script|new_sim|SIM'),
    Probe("Can the victim's own account details be used as attacker indicators?", 'victim account details indicators guardrail', DP, 'victim'),
    Probe('What does a takeover usually do after hijacking recovery?', 'after recovery hijack payee transfer', DP, 'payee'),
]
