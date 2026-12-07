# Security

This is a portfolio and reference project, not a supported product. It runs against a synthetic estate; there are no
real users or customer data.

- **Reporting a problem:** open a GitHub issue for anything that is not sensitive. For anything sensitive (for example
  a way to forge an audit event or bypass the policy enforcement point), email the owner through the contact on their
  GitHub profile rather than posting details in public.
- **Secrets:** none belong in this repository. Keys live in Secret Manager; Terraform manages the containers and who
  may read them, never the values. Project, organisation and agent identifiers are replaced by placeholders in this
  public copy; they are not credentials in any case, since access depends on IAM.
- **Known limits** are stated in `docs/slos.md`, the runbooks in `docs/runbooks/` and the README.
