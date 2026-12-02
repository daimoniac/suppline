package yamledit

import (
	"fmt"
	"strings"

	"gopkg.in/yaml.v3"
)

const allowUnusedKey = "allowUnused"

// SetAllowUnused sets allowUnused: true on every sync and in-place entry of
// repository, or removes the key when allow is false. It returns the number
// of entries changed. An entry already in the wanted state is not counted;
// no entry for repository at all is ErrNoMatch.
func SetAllowUnused(document []byte, repository string, allow bool) ([]byte, int, error) {
	repository = strings.TrimSpace(repository)
	if repository == "" {
		return nil, 0, fmt.Errorf("repository must not be empty")
	}
	root, lines, err := parseDocument(document)
	if err != nil {
		return nil, 0, err
	}
	lists := repositoryLists(root)
	if len(lists) == 0 {
		return nil, 0, errNoRepositoryLists
	}
	matched := 0
	var edits []spanEdit
	for _, list := range lists {
		for _, entry := range list.seq.Content {
			if entry.Kind != yaml.MappingNode || entry.Line < 1 {
				continue
			}
			target, err := targetRepository(list.entryTarget(entry))
			if err != nil {
				return nil, 0, err
			}
			if target != repository {
				continue
			}
			matched++
			edit, changed, err := allowUnusedEdit(lines, list, entry, allow)
			if err != nil {
				return nil, 0, fmt.Errorf("%s entry %s: %w", list.key, target, err)
			}
			if changed {
				edits = append(edits, edit)
			}
		}
	}
	if matched == 0 {
		return nil, 0, fmt.Errorf("%w: no sync or in-place entry for repository %s", ErrNoMatch, repository)
	}
	if len(edits) == 0 {
		return document, 0, nil
	}
	text, err := applySpans(lines, edits)
	if err != nil {
		return nil, 0, err
	}
	return []byte(text), len(edits), nil
}

// allowUnusedEdit returns the line edit that brings entry to the wanted state.
func allowUnusedEdit(lines []string, list repositoryList, entry *yaml.Node, allow bool) (spanEdit, bool, error) {
	key := mappingKey(entry, allowUnusedKey)
	value := mappingChild(entry, allowUnusedKey)
	if key != nil {
		if value == nil || value.Kind != yaml.ScalarNode || value.Line != key.Line {
			return spanEdit{}, false, fmt.Errorf("%s must be a boolean on one line", allowUnusedKey)
		}
		if strings.HasPrefix(strings.TrimSpace(lineAt(lines, key.Line)), "-") {
			return spanEdit{}, false, fmt.Errorf("move %s off the list item line to edit it", allowUnusedKey)
		}
		current := value.Value == "true"
		if current == allow {
			return spanEdit{}, false, nil
		}
		if !allow {
			return spanEdit{start: key.Line, end: key.Line}, true, nil
		}
		indent := leadingSpaces(lineAt(lines, key.Line))
		return spanEdit{start: key.Line, end: key.Line, block: indent + allowUnusedKey + ": true"}, true, nil
	}
	if !allow {
		return spanEdit{}, false, nil
	}
	anchorKey := "target"
	if list.key == "in-place" {
		anchorKey = "repository"
	}
	anchor := mappingKey(entry, anchorKey)
	anchorValue := mappingChild(entry, anchorKey)
	if anchor == nil || anchor.Line < 1 || anchorValue == nil || anchorValue.Line != anchor.Line {
		return spanEdit{}, false, fmt.Errorf("%s must be a scalar on one line", anchorKey)
	}
	line := lineAt(lines, anchor.Line)
	block := line + "\n" + entryKeyIndent(lines, entry) + allowUnusedKey + ": true"
	return spanEdit{start: anchor.Line, end: anchor.Line, block: block}, true, nil
}
