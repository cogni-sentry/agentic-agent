package sandbox

// The threat-hunting service owns its orchestration and prompt policy while
// reusing the validated Finding, entity, relation, and verdict primitives.
func FindingsFromModel(
	run Run,
	exchanges []ToolExchange,
	result ModelResult,
) []Finding {
	return findingsFromModelWithContext(run, exchanges, nil, result)
}

func FindingsFromModelWithContext(
	run Run,
	exchanges, prior []ToolExchange,
	result ModelResult,
) []Finding {
	return findingsFromModelWithContext(run, exchanges, prior, result)
}

func EntitiesFromModel(
	run Run,
	exchanges []ToolExchange,
	result ModelResult,
) []Entity {
	return entitiesFromModel(run, exchanges, result)
}

func RelationsFromModel(
	run Run,
	exchanges []ToolExchange,
	result ModelResult,
	entityKeys map[string]map[string]bool,
) []Relation {
	return relationsFromModelWithContext(run, exchanges, result, entityKeys)
}

func MergeEntityKeys(
	target map[string]map[string]bool,
	entities []Entity,
) {
	mergeSandboxEntityKeys(target, entities)
}

func NextContinuitySummary(
	previous string,
	result ModelResult,
	findings []Finding,
	entities []Entity,
	relations []Relation,
) string {
	return nextSandboxContinuitySummary(previous, result, findings, entities, relations)
}

func DedupeFindings(values []Finding) []Finding {
	return dedupeFindings(values)
}

func DedupeEntities(values []Entity) []Entity {
	return dedupeEntities(values)
}

func DedupeRelations(values []Relation) []Relation {
	return dedupeRelations(values)
}
