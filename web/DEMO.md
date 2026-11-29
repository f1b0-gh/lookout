# Analyst demonstration

Use the configured synthetic source and the alert's UTC window. The examples
below are expected results for the November 28 sample corpus, not a claim about
an arbitrary source. The sample is synthetic; its messages do not establish a
compromise. Keep the same investigation open while comparing searches.

| Show | Action | Expected behavior |
| --- | --- | --- |
| Governed SQL | Load **Latest events**, then **Run query** | Alice sees event identifiers 15, 14 and 11; Bob sees 12. Cedar restricts rows independently of the submitted SQL. |
| Summaries | Load **Events by owner**, then run | Alice sees a count of 3 for `alice`; Bob sees 1 for `reviewer`. These count the admitted rows in the selected interval. |
| Wildcards and field rights | Load **Message wildcard**, then run | Alice sees event 11, whose message contains `token expired`. Bob cannot query the restricted message field, including through a WHERE predicate. The refusal must contain no event data. |
| Natural language | Open **Tell us what you're looking for**, choose **Latest events**, then **Suggest SQL** | A real configured model proposes an editable SELECT. Choosing the example and generating the proposal do not execute SQL. |
| Explicit execution | Review the suggestion, **Apply to SQL draft**, then **Run query** | The same row and field policies govern the generated SQL. The result records generation provenance, including whether the draft was edited. |
| Dogwood | Compare **Available fields** and the applied-policy explanation as Alice and Bob | `message` appears in Alice's catalogue only. Fresh successful results identify Cedar row filtering and Dogwood field access separately. |
| Missing context | As Bob, ask for messages matching `*token expired*` | The model should request clarification because the required field is unavailable. It must not invent a column or silently discard that part of the request. |
| Recovery | Open a saved result in **Your queries** | The backend checks current access and reopens the retained result without executing SQL again. Historical reads do not acquire a fresh guard claim. |

The account without investigation permissions must be refused. Demonstrate
logout between accounts rather than changing an actor identifier in a request.
Opening an existing investigation or loading an example does not create another
investigation.

Provider, model and reasoning effort are operator configuration. The local
Codex-session adapter uses the explicitly selected existing ChatGPT login;
the OpenAI-compatible HTTP adapter remains available for another deployment or
a lighter model. The model receives the authorized logical catalogue, question,
UTC window and only explicitly selected previous SQL. It receives no result rows,
conversation history or private policy source.

The local scheduled source has an explicit finite approval window. It rotates
through separately approved operations in the same original journal; it does not
extend an old proof. The verified operator identity can shorten that window.
An exhausted or expired schedule refuses new native work; retained investigation
reads still require current business policy.

Qualification results and unresolved deployment checks are recorded separately
in the ignored local backlog and run reports; this walkthrough is a testable
demonstration script, not a substitute for those results.
