"""packvm - custom bytecode VM with encrypted payload.

Only ``isa``, ``vm`` and ``pack`` are needed to RUN a protected module. The
compiler (``compiler``) is a build-time tool, so it is imported lazily: a
shipped client can carry the VM without dragging the compiler along.

At runtime a protected module does:

    from packvm.vm import run          # execute the payload
    from packvm.pack import decrypt    # unpack it first

Build-time use is the normal one:

    from packvm import pack_file
    pack_file("logic.py", "client/v6_packed.py", module_name="v6_packed")
"""
import importlib

__version__ = "1.2.0"

# Submodules that are reachable as attributes of the package.
_SUBMODULES = ("aead", "guard", "whitebox", "x25519", "mlkem", "kex",
               "hwbinding", "ed25519")

# Attribute name -> submodule it lives in.
_LAZY = {
    "compile_source": "compiler",
    "Compiler": "compiler",
    "UnsupportedConstruct": "isa",
    "OPCODE_NAMES": "isa",
    "SAFE_BUILTINS": "isa",
    "SAFE_METHODS": "isa",
    "IMPORTABLE": "isa",
    "PackVMError": "isa",
    "serialize": "pack",
    "deserialize": "pack",
    "encrypt": "pack",
    "decrypt": "pack",
    "emit_loader": "pack",
    "pack_source": "pack",
    "pack_file": "pack",
    "run": "vm",
    "VM": "vm",
    "PackedProgram": "vm",
}

__all__ = sorted(set(list(_LAZY) + list(_SUBMODULES)))


def __getattr__(name):
    # PEP 562: resolve on first access so `import packvm.vm` never needs the
    # compiler module to be present.
    if name in _SUBMODULES:
        value = importlib.import_module("." + name, __name__)
        globals()[name] = value          # cache; subsequent lookups skip this
        return value
    try:
        submod = _LAZY[name]
    except KeyError:
        raise AttributeError("module %r has no attribute %r" % (__name__, name))
    value = getattr(importlib.import_module("." + submod, __name__), name)
    globals()[name] = value          # cache; subsequent lookups skip this
    return value


def __dir__():
    return sorted(set(list(globals()) + __all__))