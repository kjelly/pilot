package inventory

import (
	"fmt"

	"github.com/kjelly/pilot/internal/ansibleliteral"
	"go.yaml.in/yaml/v3"
)

// encodeManifestEntry is the one way a freeipa-dns or internal-endpoints
// manifest entry is turned into YAML before it is written: the entry's map is
// encoded, and then every string in it takes its `!unsafe` state from
// internal/ansibleliteral. old is the node the entry replaces (nil for an
// entry that is appended). A value the write did not change keeps the tag it
// had, in every mode (the Set* writers re-encode a whole entry from a decoded
// map, which has lost every tag); a value the write changed is a literal when
// the policy is Client and Ansible could treat it as a template.
func encodeManifestEntry(entry map[string]any, old *yaml.Node, policy ansibleliteral.Policy, what string) (*yaml.Node, error) {
	var node yaml.Node
	if err := node.Encode(entry); err != nil {
		return nil, err
	}
	mergeLiteralTags(&node, resolveAlias(old), policy, what)
	return &node, nil
}

func mergeLiteralTags(n, old *yaml.Node, policy ansibleliteral.Policy, path string) {
	if n == nil {
		return
	}
	switch n.Kind {
	case yaml.ScalarNode:
		hadOld := old != nil && old.Kind == yaml.ScalarNode
		var oldValue string
		var oldLiteral bool
		if hadOld {
			oldValue, oldLiteral = old.Value, ansibleliteral.IsTagged(old)
		}
		switch {
		case hadOld && oldLiteral && oldValue == n.Value:
			// Same text, same tag: the tag stays whatever type the value has.
			n.Tag = ansibleliteral.Tag
			if old.Style != 0 {
				n.Style = old.Style
			}
		case n.Tag == "!!str":
			if policy.Decide(path, n.Value, hadOld, oldValue, oldLiteral) {
				n.Tag = ansibleliteral.Tag
				n.Style = yaml.DoubleQuotedStyle
			}
		}
	case yaml.MappingNode:
		for i := 0; i+1 < len(n.Content); i += 2 {
			key := n.Content[i].Value
			mergeLiteralTags(n.Content[i+1], mappingChildNode(old, key), policy, path+"."+key)
		}
	case yaml.SequenceNode:
		var oldItems []*yaml.Node
		if old != nil && old.Kind == yaml.SequenceNode {
			oldItems = old.Content
		}
		for i, item := range n.Content {
			var counterpart *yaml.Node
			if item.Kind == yaml.ScalarNode {
				// Scalar items are matched by value: an item added or removed
				// before this one does not hand it another item's state.
				for _, o := range oldItems {
					if o = resolveAlias(o); o != nil && o.Kind == yaml.ScalarNode && o.Value == item.Value {
						counterpart = o
						break
					}
				}
			} else if i < len(oldItems) {
				counterpart = resolveAlias(oldItems[i])
			}
			mergeLiteralTags(item, counterpart, policy, fmt.Sprintf("%s[%d]", path, i))
		}
	}
}

func mappingChildNode(m *yaml.Node, key string) *yaml.Node {
	if m == nil || m.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			return resolveAlias(m.Content[i+1])
		}
	}
	return nil
}
