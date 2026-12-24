# Spec Delta

## ADDED Requirements

### Requirement: Stream filters log one warning
When a `stream` connection opens with any filter that has a word, it SHALL log one WARN saying that the filters can hide decisions: LAPI keeps the longest decision per value and type before it applies the filters. The WARN SHALL NOT stop startup or be repeated per poll or when the connection is reused after a reload. It SHALL be logged in addition to the unknown-origin WARN. `live`, `none`, and `alone` SHALL NOT log it, and blank-only filters SHALL NOT log it.

#### Scenario: Filter in stream
- **WHEN** a `stream` connection opens with `lapiOrigins` `["cscli"]`
- **THEN** exactly one WARN says that the stream filters can hide decisions

#### Scenario: Unknown origin in stream
- **WHEN** a `stream` connection opens with `lapiOrigins` `["cscli", "foo"]`
- **THEN** one WARN names `foo` and one WARN says that the stream filters can hide decisions

#### Scenario: Filter in live
- **WHEN** a `live` connection opens with `lapiScenariosNotContaining` `["http"]`
- **THEN** no WARN about the stream filters is logged
