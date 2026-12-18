"""An XML parser for documents that are not trusted, such as feeds. The only one in the package.

It refuses any document with a DOCTYPE. Every entity attack, whether it reads a local file, calls
another server or expands a few bytes into gigabytes, starts by declaring an entity, and an entity
can only be declared in a DOCTYPE. A feed has no use for one.

It also limits how deep and how large the tree can get, because a tree takes many times the
memory of the bytes it was built from.
"""

from dataclasses import dataclass
from xml.parsers import expat

# A feed nests a handful of levels. Inline XHTML in an Atom entry adds a few dozen at most.
MAX_DEPTH = 100
# Elements and attributes together. A feed of 200 long entries has a few thousand.
MAX_NODES = 100_000


class XmlError(Exception):
    """The document was refused. The message is safe to log: it never quotes the document."""


@dataclass(frozen=True, slots=True)
class Element:
    # "{namespace}name" for a name in a namespace, as in ElementTree, and the bare name otherwise.
    name: str
    attributes: dict[str, str]
    # Text and child elements in document order.
    content: list[str | Element]

    @property
    def children(self) -> list[Element]:
        return [part for part in self.content if isinstance(part, Element)]

    def find(self, *names: str) -> Element | None:
        """The first child with one of the names. Children only, not their children."""
        return next((child for child in self.children if child.name in names), None)

    def findall(self, *names: str) -> list[Element]:
        return [child for child in self.children if child.name in names]

    def text(self) -> str:
        """All the text inside, with the markup around it dropped."""
        return "".join(part if isinstance(part, str) else part.text() for part in self.content)


def parse(document: bytes) -> Element:
    parser = expat.ParserCreate(namespace_separator="}")
    # One string per run of text, instead of one per buffer that expat happened to fill.
    parser.buffer_text = True
    builder = _Builder()
    parser.StartDoctypeDeclHandler = _refuse_doctype
    parser.StartElementHandler = builder.start
    parser.EndElementHandler = builder.end
    parser.CharacterDataHandler = builder.data
    try:
        parser.Parse(document, True)
    except expat.ExpatError as error:
        # from None: the original error can quote the document.
        reason = expat.ErrorString(error.code)
        raise XmlError(f"invalid XML, line {error.lineno}: {reason}") from None
    except LookupError, ValueError:
        # The document declares an encoding that Python does not have or expat cannot use.
        raise XmlError(
            f"invalid XML, line {parser.ErrorLineNumber}: unsupported encoding"
        ) from None
    assert builder.root is not None  # noqa: S101 - expat reports a document without a root itself
    return builder.root


def _refuse_doctype(*_declaration: object) -> None:
    raise XmlError("a DOCTYPE is not allowed")


class _Builder:
    def __init__(self) -> None:
        self.root: Element | None = None
        self.open: list[Element] = []
        self.nodes = 0

    def start(self, name: str, attributes: dict[str, str]) -> None:
        self.nodes += 1 + len(attributes)
        if self.nodes > MAX_NODES:
            raise XmlError("the document has too many elements")
        if len(self.open) >= MAX_DEPTH:
            raise XmlError("the document is nested too deeply")
        element = Element(
            _qualified(name), {_qualified(key): value for key, value in attributes.items()}, []
        )
        if self.open:
            self.open[-1].content.append(element)
        else:
            self.root = element
        self.open.append(element)

    def end(self, _name: str) -> None:
        self.open.pop()

    def data(self, text: str) -> None:
        self.open[-1].content.append(text)


def _qualified(name: str) -> str:
    # expat gives a name in a namespace as "namespace}name".
    return "{" + name if "}" in name else name
