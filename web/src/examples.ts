// SQLCoord-inspired examples adapted to Lookout's logical logs schema.
// These are editor drafts, not a catalogue or a promise of source availability.
export type QueryExample = { id: string; title: string; description: string; sql: string };

export const queryExamples: readonly QueryExample[] = [
  {
    id: 'latest-events',
    title: 'Latest events',
    description: 'Inspect recent events and their owners.',
    sql: 'SELECT ts, id, owner\nFROM logs\nORDER BY ts DESC, id DESC\nLIMIT 50',
  },
  {
    id: 'events-by-owner',
    title: 'Events by owner',
    description: 'Count events in the selected UTC window.',
    sql: 'SELECT owner, COUNT(*) AS events\nFROM logs\nGROUP BY owner\nORDER BY events DESC, owner ASC\nLIMIT 20',
  },
  {
    id: 'message-search',
    title: 'Message wildcard',
    description: 'Find messages containing “token expired”. Edit the text to explore another pattern.',
    sql: "SELECT ts, id, owner, message\nFROM logs\nWHERE wc_match(message, '*token expired*')\nORDER BY ts DESC, id DESC\nLIMIT 50",
  },
];

// Questions are drafts too: selecting one neither calls a model nor executes SQL.
export const questionExamples = [
  { title: 'Latest events', question: 'Show the 20 latest events with their timestamp, identifier and owner.' },
  { title: 'Events by owner', question: 'Count events by owner in the selected time window.' },
  { title: 'Message wildcard', question: "Find messages matching '*token expired*' with wc_match. Show timestamp, identifier, owner and message for the 20 latest matches." },
] as const;
