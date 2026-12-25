# ADR-0018: Go for the server, gateway and agent

Status: accepted, 24 December 2026. Changes ADR-0002, which chose Python and FastAPI
for the server.

**Why:** OPA and Cosign are Go projects and can be built in. Each part is one file to
install, which suits networks without internet access. One backend language is easier
for a small project to maintain.

**Cost:** API screens and AI features may take longer to write than in Python.

**Kept from ADR-0002:** clear module boundaries, and the gateway as a separate program
with its own identity. The web app stays in React and TypeScript.

Step 1 started with only the Go standard library; ADR-0019 adds the PostgreSQL driver. New dependencies need a reason and a review.
