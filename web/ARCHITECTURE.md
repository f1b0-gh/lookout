# Lookout investigation workspace architecture

The browser brings evidence, searches and pivots together so analysts can follow a lead without losing the context of the investigation.

## How it works

Workspace code coordinates the current exploration. Pivot helpers carry the relevant fields to the next query. Hunt code handles saved investigative work.

## State and failure handling

The browser owns selections and pending requests. The server controls access to the data. A saved query still needs an authorized execution before its results can be displayed.

## Source

- [src/workspace.ts](src/workspace.ts)
- [src/pivots.ts](src/pivots.ts)
- [src/hunts.ts](src/hunts.ts)
- [tests](tests)
- [package.json](package.json)
