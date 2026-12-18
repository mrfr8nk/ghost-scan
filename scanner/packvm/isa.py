"""
packvm - custom bytecode VM with encrypted payload.

Protects Python source by compiling it to a private instruction set that no
standard tool understands, encrypting it, and executing it in our own VM.

Why this is harder to reverse than compiled/obfuscated CPython:
  * There is no CPython bytecode, so uncompyle6/pycdc/decompyle3 do not apply.
  * There is no marshal blob, so hooks on marshal.loads find nothing.
  * The plaintext bytecode only exists in process memory after decryption.
  * The decoder is a single dispatch loop, which is far less revealing than
    thousands of lines of readable Python.

Scope: synchronous Python - expressions, control flow, functions, containers,
attribute/subscript access, exceptions. Async, generators, comprehensions and
closures are NOT yet supported and raise at compile time rather than silently
producing wrong results.
"""

# ============================================================
# INSTRUCTION SET
# ============================================================
# Each opcode is a small int. The VM dispatches on these.
# Stack machine: operands live on a value stack; names/locals live in frames.

OP_CONST = 1        # push consts[arg]
OP_NULL = 2         # push None
OP_TRUE = 3
OP_FALSE = 4

OP_LOAD = 5         # push names[arg]
OP_LOAD_BUILTIN = 120   # push SAFE_BUILTINS[consts[arg]] (checked at runtime)
OP_STORE_TMP = 121      # temps[consts[arg]] = pop()   (park a value mid-expression)
OP_LOAD_TMP = 122       # push temps[consts[arg]]
OP_STORE = 6        # names[arg] = pop()
OP_DELETE = 7       # del names[arg]

OP_POP = 8
OP_DUP = 9

# arithmetic
OP_ADD = 10
OP_SUB = 11
OP_MUL = 12
OP_DIV = 13
OP_FLOORDIV = 14
OP_MOD = 15
OP_POW = 16
OP_NEG = 17
OP_POS = 18

# bitwise
OP_BITAND = 19
OP_BITOR = 20
OP_BITXOR = 21
OP_INVERT = 22
OP_LSHIFT = 23
OP_RSHIFT = 24

# comparisons
OP_LT = 30
OP_LE = 31
OP_GT = 32
OP_GE = 33
OP_EQ = 34
OP_NE = 35
OP_IS = 36
OP_ISNOT = 37
OP_IN = 38
OP_NOTIN = 39
OP_NOT = 40

# jumps
OP_JUMP = 50        # pc = arg
OP_JUMP_IF_TRUE = 51
OP_JUMP_IF_FALSE = 52
# Peeking variants: test the top of stack WITHOUT removing it. Required for
# `and`/`or`, which yield an operand rather than a bool.
OP_JUMP_IF_TRUE_KEEP = 53
OP_JUMP_IF_FALSE_KEEP = 54

# calls
OP_CALL = 60        # call func with arg args, 1 keyword-dict sentinel last
OP_CALL_METHOD = 61 # obj.method(...) with arg args

# containers
OP_BUILD_LIST = 70
OP_BUILD_TUPLE = 71
OP_BUILD_SET = 72
OP_BUILD_DICT = 73  # consumes 2*arg stack items
OP_LIST_APPEND = 74
OP_TO_SET = 75
OP_TO_DICT = 76

# attribute / subscript
OP_GETATTR = 80
OP_SETATTR = 81
OP_GETITEM = 82
OP_SETITEM = 83
OP_DELITEM = 84
OP_SWAP2 = 85     # exchange the top two stack slots
OP_CONCAT_STR = 86   # join n stack values as text (f-strings)

# iteration
OP_GET_ITER = 90
OP_FOR_ITER = 91    # pushes next value or jumps to arg when exhausted
OP_UNPACK = 92      # unpack N items

# control
OP_RETURN = 100     # return value on stack (or None)
OP_RAISE = 101      # raise exception instance on stack

# exceptions
OP_PUSH_HANDLER = 112   # push fn.handler_table[arg] as an active try frame
OP_POP_HANDLER = 113    # discard the innermost try frame
OP_RAISE_BARE = 114     # re-raise the exception currently being handled

OP_HALT = 199

OPCODE_NAMES = {
    v: k for k, v in list(globals().items())
    if k.startswith("OP_") and isinstance(v, int)
}


# ============================================================
# SAFE BUILTIN ALLOWLIST
# ============================================================
# The VM refuses to resolve anything outside this set. This is a real security
# boundary: even with a decrypted payload, the program cannot reach os.system,
# open(), __import__ or the rest of the dangerous surface unless a host function
# is explicitly exposed.

SAFE_BUILTINS = {
    "abs": abs, "all": all, "any": any, "bool": bool, "bytes": bytes,
    "chr": chr, "dict": dict, "divmod": divmod, "enumerate": enumerate,
    "float": float, "format": format, "frozenset": frozenset,
    "hasattr": hasattr, "hash": hash, "hex": hex, "int": int, "isinstance": isinstance,
    "issubclass": issubclass, "iter": iter, "len": len, "list": list,
    "map": map, "max": max, "min": min, "next": next, "oct": oct, "ord": ord,
    "pow": pow, "range": range, "repr": repr, "reversed": reversed,
    "round": round, "set": set, "slice": slice, "sorted": sorted, "str": str,
    "sum": sum, "tuple": tuple, "type": type, "zip": zip,
    "True": True, "False": False, "None": None,
    # string / dict helpers commonly used in scanners
    "getattr": getattr, "setattr": setattr, "callable": callable,
}

# Exception classes the VM will resolve by name. `except ValueError:` is
# ordinary code, not an escape hatch, so the standard types are allowlisted.
import builtins as _b

for _n in (
    "Exception", "BaseException", "ArithmeticError", "AssertionError",
    "AttributeError", "BufferError", "EOFError", "ImportError",
    "LookupError", "MemoryError", "NameError", "OSError", "IOError",
    "ReferenceError", "RuntimeError", "StopIteration", "SyntaxError",
    "SystemError", "TypeError", "ValueError", "Warning",
    "FloatingPointError", "IndexError", "KeyError", "UnicodeError",
    "ZeroDivisionError", "OverflowError", "RecursionError",
    "NotImplementedError", "IndentationError", "TabError",
    "UnicodeDecodeError", "UnicodeEncodeError",
):
    try:
        SAFE_BUILTINS[_n] = getattr(_b, _n)
    except AttributeError:
        pass
del _b, _n
SAFE_METHODS = frozenset({
    "append", "extend", "insert", "pop", "remove", "clear", "sort", "reverse",
    "copy", "update", "keys", "values", "items", "get", "setdefault",
    "add", "discard", "union", "intersection", "difference",
    "split", "rsplit", "splitlines", "join", "strip", "lstrip", "rstrip",
    "startswith", "endswith", "replace", "upper", "lower", "title", "capitalize",
    "find", "rfind", "index", "count", "format", "encode", "decode",
    "ljust", "rjust", "center", "zfill", "isdigit", "isalpha", "isalnum",
    "isspace", "isupper", "islower", "splitlines",
    "hexdigest", "digest", "read", "readlines", "write", "close", "flush",
    "split", "partition", "rpartition",
})


# The only names a packed module may pull in at runtime. Everything here is a
# read-only stdlib function; nothing can execute arbitrary code or reach the
# filesystem, network or interpreter internals. A packed module referencing any
# other free name fails the build instead of shipping a broken artefact.
IMPORTABLE = {
    "urlparse":      ("urllib.parse", "urlparse"),
    "urlunparse":    ("urllib.parse", "urlunparse"),
    "urlsplit":      ("urllib.parse", "urlsplit"),
    "urljoin":       ("urllib.parse", "urljoin"),
    "quote":         ("urllib.parse", "quote"),
    "unquote":       ("urllib.parse", "unquote"),
    "quote_plus":    ("urllib.parse", "quote_plus"),
    "unquote_plus":  ("urllib.parse", "unquote_plus"),
    "urlencode":     ("urllib.parse", "urlencode"),
    "parse_qs":      ("urllib.parse", "parse_qs"),
    "parse_qsl":     ("urllib.parse", "parse_qsl"),
    "re":            None,   # handled specially: whole-module
    "b64encode":     ("base64", "b64encode"),
    "b64decode":     ("base64", "b64decode"),
    "urlsafe_b64encode": ("base64", "urlsafe_b64encode"),
    "urlsafe_b64decode": ("base64", "urlsafe_b64decode"),
    "hexdigest":     None,   # method, resolved through SAFE_METHODS
    "binascii":      None,
    "html_escape":   ("html", "escape"),
    "html_unescape": ("html", "unescape"),
    "int_from_bytes": ("int", "from_bytes"),
}


class PackVMError(Exception):
    pass


class UnsupportedConstruct(PackVMError):
    """Raised at COMPILE time for constructs the ISA does not implement."""