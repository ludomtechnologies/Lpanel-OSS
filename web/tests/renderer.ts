import { createRenderer } from 'vue'

// Mount the real form and router with Vue's custom renderer in the Node test environment.
export class TestNode extends EventTarget {
  parent: TestNode | null = null
  children: TestNode[] = []
  props: Record<string, unknown> = {}
  text = ''
  value = ''
  _value: unknown
  selected = false
  selectedIndex = -1

  constructor(readonly tag: string) { super() }

  get options() { return this.findAll('option') }
  get content(): string { return this.text + this.children.map((child) => child.content).join('') }

  getRootNode(): TestNode {
    return this.parent?.getRootNode() ?? this
  }

  findAll(tag: string): TestNode[] {
    if (this.tag === tag) return [this]
    return this.children.flatMap((child) => child.findAll(tag))
  }

  detach() {
    if (!this.parent) return
    this.parent.children.splice(this.parent.children.indexOf(this), 1)
    this.parent = null
  }

  button(label: string) {
    const button = this.findAll('button').find((node) => node.content === label)
    if (!button) throw new Error(`Missing button: ${label}`)
    return button
  }

  click() {
    (this.props.onClick as () => void)()
  }
}

export const renderer = createRenderer<TestNode, TestNode>({
  createElement: (tag) => new TestNode(tag),
  createText: (text) => Object.assign(new TestNode('#text'), { text }),
  createComment: () => new TestNode('#comment'),
  setText: (node, text) => { node.text = text },
  setElementText: (node, text) => { node.text = text },
  patchProp(node, key, _previous, value) {
    node.props[key] = value
    if (key === 'value') {
      node._value = value
      node.value = String(value ?? '')
    }
  },
  parentNode: (node) => node.parent,
  nextSibling: (node) => node.parent?.children[node.parent.children.indexOf(node) + 1] ?? null,
  insert(node, parent, anchor) {
    node.detach()
    parent.children.splice(anchor ? parent.children.indexOf(anchor) : parent.children.length, 0, node)
    node.parent = parent
  },
  remove: (node) => node.detach(),
})
