# Recorded synthetic analysis streams (step ATP-8)

Synthetic, hand-made SSE bodies in the shape of the Anthropic Messages stream and the OpenAI Chat
Completions stream, answering an `atp_analysis` structured-output request. They were never
produced by a real model (no key exists in tests; tests never call an LLM). `*-ok` holds a valid
`atp-analysis-output/1`; `*-adversarial` holds URLs, markdown links/images, HTML, a bidi
override, an unknown citation (`E99`), an uncited sentence and benign recommendations for a
high-severity target, to exercise the server-side validator (A7).
