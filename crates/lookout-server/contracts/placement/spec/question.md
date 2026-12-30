---
type: Specification
---

# Lookout journal placement

Can a server open only the requested authority, even after a crash, without creating a replacement for a missing store?

[Failure boundaries](guide.md)

```atka-obligations
{
  "guide": "guide.md",
  "model": "placement.qnt",
  "contract": {
    "profile": "atka-obligations/1",
    "interface": {
      "operation": "placement",
      "inputs": [
        "event"
      ],
      "exits": [
        "returned"
      ],
      "key": [
        "domain"
      ]
    },
    "clauses": [
      {
        "id": "Isolated",
        "predicate": {
          "kind": "invariant",
          "property": "Isolated"
        },
        "imports": []
      },
      {
        "id": "Existing",
        "predicate": {
          "kind": "invariant",
          "property": "Existing"
        },
        "imports": [
          "Isolated"
        ]
      }
    ]
  }
}
```
