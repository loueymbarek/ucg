# ADR-0021: The organisation comes from the verified identity

Status: accepted, 25 December 2026. Carries out FR-008.

**Pipelines:** the key record names the organisation. **Gateways:** the certificate has the address
`ucg://gateway/<organisation>/<gateway>`, and only this exact form is accepted. Handlers get the
organisation together with the identity, and reach its policy, signing key and records only through it.

**One signing key for each organisation.** A grant for one client fails at another client's gateway by its
signature alone. The server refuses to start if two organisations have the same key.

**Damage stays local:** an organisation with damaged records is refused; the others continue.

**Cost:** keys and certificates from before this change must be made again. A new organisation needs the
offline CA key and a restart.
