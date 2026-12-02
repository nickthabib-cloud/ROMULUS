"""The question-driven hunt engine: a hunt asks narrow, typed questions of the sources, counts before it looks,
refines an answer that is too large instead of reading it, and keeps every hit as a list entry with its exact counts,
exemplars and reproducing query. It runs beside the record-streaming engine and is chosen per hunt."""
