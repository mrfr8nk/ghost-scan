"""
packvm.vm - the interpreter for packvm bytecode.

One dispatch loop, a value stack and a frame of locals. This is the whole
decoder; there is no Python source and no CPython bytecode anywhere in the
protected payload.
"""
from .isa import (
    OP_CONST, OP_NULL, OP_TRUE, OP_FALSE,
    OP_LOAD, OP_STORE, OP_DELETE, OP_POP, OP_DUP, OP_LOAD_BUILTIN,
    OP_STORE_TMP, OP_LOAD_TMP,
    OP_ADD, OP_SUB, OP_MUL, OP_DIV, OP_FLOORDIV, OP_MOD, OP_POW, OP_NEG, OP_POS,
    OP_BITAND, OP_BITOR, OP_BITXOR, OP_INVERT, OP_LSHIFT, OP_RSHIFT,
    OP_LT, OP_LE, OP_GT, OP_GE, OP_EQ, OP_NE, OP_IS, OP_ISNOT,
    OP_IN, OP_NOTIN, OP_NOT,
    OP_JUMP, OP_JUMP_IF_TRUE, OP_JUMP_IF_FALSE,
    OP_JUMP_IF_TRUE_KEEP, OP_JUMP_IF_FALSE_KEEP,
    OP_CALL, OP_CALL_METHOD,
    OP_BUILD_LIST, OP_BUILD_TUPLE, OP_BUILD_SET, OP_BUILD_DICT, OP_TO_SET, OP_TO_DICT,
    OP_GETATTR, OP_SETATTR, OP_GETITEM, OP_SETITEM, OP_DELITEM, OP_SWAP2, OP_CONCAT_STR,
    OP_GET_ITER, OP_FOR_ITER, OP_UNPACK,
    OP_RETURN, OP_RAISE, OP_HALT,
    OP_PUSH_HANDLER, OP_POP_HANDLER, OP_RAISE_BARE,
    SAFE_BUILTINS, SAFE_METHODS,
    PackVMError,
)


class VMError(PackVMError):
    pass


class _Return(Exception):
    def __init__(self, value):
        self.value = value


class _Frame:
    __slots__ = ("fn", "locals", "stack", "temps")

    def __init__(self, fn, args, defaults):
        self.fn = fn
        self.stack = []
        self.temps = {}
        self.locals = {}
        for i, p in enumerate(fn.params):
            if i < len(args):
                self.locals[p] = args[i]
            else:
                off = i - len(args)
                self.locals[p] = defaults[off] if off < len(defaults) else None


class PackedProgram:
    """A decrypted, ready-to-run packvm program."""

    def __init__(self, mod, host_globals=None):
        self.mod = mod
        self.host = dict(host_globals or {})
        self.functions = {}
        self.globals = dict(self.host)
        # Module-level literal constants (sets, tuples, dicts) must be seeded so
        # packed functions can reference them by name.
        for name, value in (getattr(mod, "const_globals", {}) or {}).items():
            self.globals.setdefault(name, value)
        for name in mod.globals:
            self.globals.setdefault(name, None)

    # -- public surface -------------------------------------------------
    def _invoke(self, fn, args):
        return VM(self)._invoke(fn, args)

    def call(self, name, *args, **kwargs):
        if kwargs:
            raise VMError("keyword arguments are not supported")
        fn = self.functions.get(name) or self.mod.functions.get(name)
        if fn is None:
            raise VMError("no such function: %s" % name)
        return self._invoke(fn, list(args))

    def __getattr__(self, item):
        # Never shadow real attributes: this hook only exists to expose packed
        # functions by name. Underscore-prefixed names are allowed only when
        # they are genuine packed functions, so private helpers such as
        # _to_registrable stay reachable without opening the door to
        # self.functions / self.mod internals.
        if item.startswith("_") and item not in self.functions:
            raise AttributeError(item)
        try:
            fn = self.functions[item]
        except KeyError:
            raise AttributeError(item)
        return _BoundFunction(self, fn)

    def __dir__(self):
        return list(self.mod.exports)


class _BoundFunction:
    __slots__ = ("_prog", "_fn")

    def __init__(self, prog, fn):
        self._prog = prog
        self._fn = fn

    def __call__(self, *args, **kwargs):
        if kwargs:
            raise VMError("keyword arguments are not supported")
        return self._prog._invoke(self._fn, list(args))

    @property
    def __name__(self):
        return self._fn.name


class VM:
    def __init__(self, program):
        self.p = program

    # -- name resolution -------------------------------------------------
    def _lookup(self, frame, name):
        if name in frame.locals:
            return frame.locals[name]
        g = self.p.globals
        if name in g:
            return g[name]
        if name == "True":
            return True
        if name == "False":
            return False
        if name is None or name == "None":
            return None
        # packed functions are reachable by bare name
        fn = self.p.functions.get(name)
        if fn is not None:
            return _BoundFunction(self.p, fn)
        if name in SAFE_BUILTINS:
            return SAFE_BUILTINS[name]
        raise VMError("undefined name: %s" % name)

    # -- calls -----------------------------------------------------------
    def _invoke(self, fn, args):
        frame = _Frame(fn, args, getattr(fn, "defaults", []))
        pc = 0
        code = fn.code
        consts, names, stack = fn.consts, fn.names, frame.stack
        # Active try frames: (try_start, try_end, entries, saved_stack_depth)
        handlers = []
        pending_exc = [None]

        try:
            while True:
                op, arg = code[pc]
                pc += 1

                # ---- loads / stores ----
                if op == OP_CONST:
                    stack.append(consts[arg])
                elif op == OP_NULL:
                    stack.append(None)
                elif op == OP_TRUE:
                    stack.append(True)
                elif op == OP_FALSE:
                    stack.append(False)
                elif op == OP_LOAD:
                    stack.append(self._lookup(frame, names[arg]))
                elif op == OP_LOAD_BUILTIN:
                    bname = consts[arg]
                    if bname not in SAFE_BUILTINS:
                        raise VMError("builtin %r is not allowlisted" % bname)
                    stack.append(SAFE_BUILTINS[bname])
                elif op == OP_STORE_TMP:
                    frame.temps[consts[arg]] = stack.pop()
                elif op == OP_LOAD_TMP:
                    stack.append(frame.temps[consts[arg]])
                elif op == OP_STORE:
                    frame.locals[names[arg]] = stack.pop()
                elif op == OP_DELETE:
                    frame.locals.pop(names[arg], None)
                elif op == OP_POP:
                    stack.pop()
                elif op == OP_DUP:
                    stack.append(stack[-1])

                # ---- arithmetic ----
                elif op == OP_ADD:
                    b = stack.pop(); a = stack.pop(); stack.append(a + b)
                elif op == OP_SUB:
                    b = stack.pop(); a = stack.pop(); stack.append(a - b)
                elif op == OP_MUL:
                    b = stack.pop(); a = stack.pop(); stack.append(a * b)
                elif op == OP_DIV:
                    b = stack.pop(); a = stack.pop(); stack.append(a / b)
                elif op == OP_FLOORDIV:
                    b = stack.pop(); a = stack.pop(); stack.append(a // b)
                elif op == OP_MOD:
                    b = stack.pop(); a = stack.pop(); stack.append(a % b)
                elif op == OP_POW:
                    b = stack.pop(); a = stack.pop(); stack.append(a ** b)
                elif op == OP_NEG:
                    stack.append(-stack.pop())
                elif op == OP_POS:
                    stack.append(+stack.pop())
                elif op == OP_BITAND:
                    b = stack.pop(); a = stack.pop(); stack.append(a & b)
                elif op == OP_BITOR:
                    b = stack.pop(); a = stack.pop(); stack.append(a | b)
                elif op == OP_BITXOR:
                    b = stack.pop(); a = stack.pop(); stack.append(a ^ b)
                elif op == OP_INVERT:
                    stack.append(~stack.pop())
                elif op == OP_LSHIFT:
                    b = stack.pop(); a = stack.pop(); stack.append(a << b)
                elif op == OP_RSHIFT:
                    b = stack.pop(); a = stack.pop(); stack.append(a >> b)

                # ---- comparison ----
                elif op == OP_LT:
                    b = stack.pop(); a = stack.pop(); stack.append(a < b)
                elif op == OP_LE:
                    b = stack.pop(); a = stack.pop(); stack.append(a <= b)
                elif op == OP_GT:
                    b = stack.pop(); a = stack.pop(); stack.append(a > b)
                elif op == OP_GE:
                    b = stack.pop(); a = stack.pop(); stack.append(a >= b)
                elif op == OP_EQ:
                    b = stack.pop(); a = stack.pop(); stack.append(a == b)
                elif op == OP_NE:
                    b = stack.pop(); a = stack.pop(); stack.append(a != b)
                elif op == OP_IS:
                    b = stack.pop(); a = stack.pop(); stack.append(a is b)
                elif op == OP_ISNOT:
                    b = stack.pop(); a = stack.pop(); stack.append(a is not b)
                elif op == OP_IN:
                    b = stack.pop(); a = stack.pop(); stack.append(a in b)
                elif op == OP_NOTIN:
                    b = stack.pop(); a = stack.pop(); stack.append(a not in b)
                elif op == OP_NOT:
                    stack.append(not stack.pop())

                # ---- jumps ----
                elif op == OP_JUMP:
                    pc = arg
                elif op == OP_JUMP_IF_TRUE:
                    if stack.pop():
                        pc = arg
                elif op == OP_JUMP_IF_FALSE:
                    if not stack.pop():
                        pc = arg
                elif op == OP_JUMP_IF_TRUE_KEEP:
                    if stack[-1]:
                        pc = arg
                elif op == OP_JUMP_IF_FALSE_KEEP:
                    if not stack[-1]:
                        pc = arg

                # ---- calls ----
                elif op == OP_CALL:
                    nargs = arg
                    args = [stack.pop() for _ in range(nargs)][::-1]
                    callee = stack.pop()
                    stack.append(self._call(callee, args))
                elif op == OP_CALL_METHOD:
                    nargs, cidx = arg
                    name = consts[cidx]
                    args = [stack.pop() for _ in range(nargs)][::-1]
                    obj = stack.pop()
                    stack.append(self._call_method(obj, name, args))

                # ---- containers ----
                elif op == OP_BUILD_LIST:
                    stack.append([stack.pop() for _ in range(arg)][::-1])
                elif op == OP_BUILD_TUPLE:
                    stack.append(tuple(stack.pop() for _ in range(arg))[::-1])
                elif op == OP_BUILD_SET:
                    stack.append(set(stack.pop() for _ in range(arg)))
                elif op == OP_BUILD_DICT:
                    items = [stack.pop() for _ in range(arg * 2)][::-1]
                    stack.append(dict(zip(items[0::2], items[1::2])))
                elif op == OP_TO_SET:
                    stack.append(set(stack.pop()))
                elif op == OP_TO_DICT:
                    stack.append(dict(stack.pop()))

                # ---- attribute / item ----
                elif op == OP_GETATTR:
                    stack.append(self._getattr(stack.pop(), consts[arg]))
                elif op == OP_SETATTR:
                    val = stack.pop(); obj = stack.pop()
                    self._setattr(obj, consts[arg], val)
                elif op == OP_GETITEM:
                    key = stack.pop(); obj = stack.pop()
                    stack.append(obj[key])
                elif op == OP_SETITEM:
                    val = stack.pop(); key = stack.pop(); obj = stack.pop()
                    obj[key] = val
                elif op == OP_DELITEM:
                    key = stack.pop(); obj = stack.pop()
                    del obj[key]
                elif op == OP_SWAP2:
                    stack[-1], stack[-2] = stack[-2], stack[-1]
                elif op == OP_CONCAT_STR:
                    vals = [stack.pop() for _ in range(arg)][::-1]
                    stack.append("".join("" if v is None else str(v) for v in vals))

                # ---- iteration ----
                elif op == OP_GET_ITER:
                    stack.append(iter(stack.pop()))
                elif op == OP_FOR_ITER:
                    it = stack[-1]
                    try:
                        stack.append(next(it))
                    except StopIteration:
                        stack.pop()
                        pc = arg
                elif op == OP_UNPACK:
                    n = arg
                    seq = stack.pop()
                    vals = list(seq)
                    if len(vals) != n:
                        raise VMError("unpack expects %d values, got %d" % (n, len(vals)))
                    stack.extend(reversed(vals))

                # ---- control ----
                elif op == OP_RETURN:
                    raise _Return(stack.pop() if stack else None)
                elif op == OP_RAISE:
                    exc = stack.pop()
                    if pending_exc[0] is not None:
                        raise pending_exc[0]
                    if isinstance(exc, type) and issubclass(exc, BaseException):
                        raise exc()
                    raise exc
                elif op == OP_PUSH_HANDLER:
                    entry = getattr(fn, "handler_table", [])[arg]
                    handlers.append([pc, entry[1], entry[2], len(stack)])
                elif op == OP_POP_HANDLER:
                    if handlers:
                        handlers.pop()
                elif op == OP_RAISE_BARE:
                    raise pending_exc[0] if pending_exc[0] is not None else VMError("no active exception")
                elif op == OP_HALT:
                    return None
                else:
                    raise VMError("unknown opcode %r at pc=%d" % (op, pc - 1))

        except _Return as r:
            return r.value
        except _Return:  # pragma: no cover
            return None
        except BaseException as exc:
            # Unwind to the innermost try frame that covers the failing pc.
            while handlers:
                start, end, entries, depth = handlers[-1]
                if start <= pc - 1 < end:
                    for hpc, types in entries:
                        if not types:
                            target = hpc
                            break
                        for tname in types:
                            texc = self._resolve_exc_type(tname)
                            if isinstance(exc, texc):
                                target = hpc
                                break
                        else:
                            continue
                        break
                    else:
                        target = None
                    if target is not None:
                        del stack[depth:]
                        stack.append(exc)
                        pending_exc[0] = exc
                        handlers.pop()
                        pc = target
                        return self._resume(fn, frame, pc, stack, pending_exc)
                handlers.pop()
            raise

    def _resolve_exc_type(self, name):
        """Look up an exception class by name from builtins or host globals."""
        import builtins
        obj = getattr(builtins, name, None)
        if obj is None:
            obj = self.p.globals.get(name)
        if isinstance(obj, type) and issubclass(obj, BaseException):
            return obj
        return Exception

    def _resume(self, fn, frame, pc, stack, pending_exc):
        """Continue executing a function at a handler entry point."""
        code = fn.code
        consts, names = fn.consts, fn.names
        handlers = [None]   # handler frames are not preserved across resume
        try:
            while True:
                op, arg = code[pc]
                pc += 1
                if op == OP_CONST:
                    stack.append(consts[arg])
                elif op == OP_NULL:
                    stack.append(None)
                elif op == OP_TRUE:
                    stack.append(True)
                elif op == OP_FALSE:
                    stack.append(False)
                elif op == OP_LOAD:
                    stack.append(self._lookup(frame, names[arg]))
                elif op == OP_LOAD_BUILTIN:
                    bname = consts[arg]
                    if bname not in SAFE_BUILTINS:
                        raise VMError("builtin %r is not allowlisted" % bname)
                    stack.append(SAFE_BUILTINS[bname])
                elif op == OP_STORE_TMP:
                    frame.temps[consts[arg]] = stack.pop()
                elif op == OP_LOAD_TMP:
                    stack.append(frame.temps[consts[arg]])
                elif op == OP_STORE:
                    frame.locals[names[arg]] = stack.pop()
                elif op == OP_POP:
                    stack.pop()
                elif op == OP_DUP:
                    stack.append(stack[-1])
                elif op == OP_ADD:
                    b = stack.pop(); a = stack.pop(); stack.append(a + b)
                elif op == OP_SUB:
                    b = stack.pop(); a = stack.pop(); stack.append(a - b)
                elif op == OP_MUL:
                    b = stack.pop(); a = stack.pop(); stack.append(a * b)
                elif op == OP_DIV:
                    b = stack.pop(); a = stack.pop(); stack.append(a / b)
                elif op == OP_FLOORDIV:
                    b = stack.pop(); a = stack.pop(); stack.append(a // b)
                elif op == OP_MOD:
                    b = stack.pop(); a = stack.pop(); stack.append(a % b)
                elif op == OP_POW:
                    b = stack.pop(); a = stack.pop(); stack.append(a ** b)
                elif op == OP_NEG:
                    stack.append(-stack.pop())
                elif op == OP_POS:
                    stack.append(+stack.pop())
                elif op == OP_BITAND:
                    b = stack.pop(); a = stack.pop(); stack.append(a & b)
                elif op == OP_BITOR:
                    b = stack.pop(); a = stack.pop(); stack.append(a | b)
                elif op == OP_BITXOR:
                    b = stack.pop(); a = stack.pop(); stack.append(a ^ b)
                elif op == OP_INVERT:
                    stack.append(~stack.pop())
                elif op == OP_LSHIFT:
                    b = stack.pop(); a = stack.pop(); stack.append(a << b)
                elif op == OP_RSHIFT:
                    b = stack.pop(); a = stack.pop(); stack.append(a >> b)
                elif op == OP_LT:
                    b = stack.pop(); a = stack.pop(); stack.append(a < b)
                elif op == OP_LE:
                    b = stack.pop(); a = stack.pop(); stack.append(a <= b)
                elif op == OP_GT:
                    b = stack.pop(); a = stack.pop(); stack.append(a > b)
                elif op == OP_GE:
                    b = stack.pop(); a = stack.pop(); stack.append(a >= b)
                elif op == OP_EQ:
                    b = stack.pop(); a = stack.pop(); stack.append(a == b)
                elif op == OP_NE:
                    b = stack.pop(); a = stack.pop(); stack.append(a != b)
                elif op == OP_IS:
                    b = stack.pop(); a = stack.pop(); stack.append(a is b)
                elif op == OP_ISNOT:
                    b = stack.pop(); a = stack.pop(); stack.append(a is not b)
                elif op == OP_IN:
                    b = stack.pop(); a = stack.pop(); stack.append(a in b)
                elif op == OP_NOTIN:
                    b = stack.pop(); a = stack.pop(); stack.append(a not in b)
                elif op == OP_NOT:
                    stack.append(not stack.pop())
                elif op == OP_JUMP:
                    pc = arg
                elif op == OP_JUMP_IF_TRUE:
                    if stack.pop():
                        pc = arg
                elif op == OP_JUMP_IF_FALSE:
                    if not stack.pop():
                        pc = arg
                elif op == OP_JUMP_IF_TRUE_KEEP:
                    if stack[-1]:
                        pc = arg
                elif op == OP_JUMP_IF_FALSE_KEEP:
                    if not stack[-1]:
                        pc = arg
                elif op == OP_CALL:
                    cargs = [stack.pop() for _ in range(arg)][::-1]
                    stack.append(self._call(stack.pop(), cargs))
                elif op == OP_CALL_METHOD:
                    nargs, cidx = arg
                    cargs = [stack.pop() for _ in range(nargs)][::-1]
                    stack.append(self._call_method(stack.pop(), consts[cidx], cargs))
                elif op == OP_BUILD_LIST:
                    stack.append([stack.pop() for _ in range(arg)][::-1])
                elif op == OP_BUILD_TUPLE:
                    stack.append(tuple(stack.pop() for _ in range(arg))[::-1])
                elif op == OP_BUILD_SET:
                    stack.append(set(stack.pop() for _ in range(arg)))
                elif op == OP_BUILD_DICT:
                    items = [stack.pop() for _ in range(arg * 2)][::-1]
                    stack.append(dict(zip(items[0::2], items[1::2])))
                elif op == OP_TO_SET:
                    stack.append(set(stack.pop()))
                elif op == OP_TO_DICT:
                    stack.append(dict(stack.pop()))
                elif op == OP_GETATTR:
                    stack.append(self._getattr(stack.pop(), consts[arg]))
                elif op == OP_SETATTR:
                    val = stack.pop(); obj = stack.pop()
                    self._setattr(obj, consts[arg], val)
                elif op == OP_GETITEM:
                    key = stack.pop(); obj = stack.pop(); stack.append(obj[key])
                elif op == OP_SETITEM:
                    val = stack.pop(); key = stack.pop(); obj = stack.pop(); obj[key] = val
                elif op == OP_DELITEM:
                    key = stack.pop(); obj = stack.pop(); del obj[key]
                elif op == OP_SWAP2:
                    stack[-1], stack[-2] = stack[-2], stack[-1]
                elif op == OP_CONCAT_STR:
                    vals = [stack.pop() for _ in range(arg)][::-1]
                    stack.append("".join("" if v is None else str(v) for v in vals))
                elif op == OP_GET_ITER:
                    stack.append(iter(stack.pop()))
                elif op == OP_FOR_ITER:
                    it = stack[-1]
                    try:
                        stack.append(next(it))
                    except StopIteration:
                        stack.pop()
                        pc = arg
                elif op == OP_UNPACK:
                    seq = stack.pop()
                    vals = list(seq)
                    if len(vals) != arg:
                        raise VMError("unpack expects %d values, got %d" % (arg, len(vals)))
                    stack.extend(reversed(vals))
                elif op == OP_PUSH_HANDLER:
                    entry = getattr(fn, "handler_table", [])[arg]
                    handlers[-1] = [pc, entry[1], entry[2], len(stack)]
                elif op == OP_POP_HANDLER:
                    pass
                elif op == OP_RAISE:
                    exc = stack.pop()
                    if isinstance(exc, type) and issubclass(exc, BaseException):
                        raise exc()
                    raise exc
                elif op == OP_RAISE_BARE:
                    raise pending_exc[0]
                elif op == OP_RETURN:
                    raise _Return(stack.pop() if stack else None)
                elif op == OP_HALT:
                    return None
                else:
                    raise VMError("unknown opcode %r at pc=%d" % (op, pc - 1))
        except _Return as r:
            return r.value

    # -- guarded attribute access ----------------------------------------
    def _getattr(self, obj, attr):
        if attr.startswith("__") and attr.endswith("__"):
            raise VMError("dunder attribute access is blocked: %s" % attr)
        try:
            value = getattr(obj, attr)
        except AttributeError:
            raise VMError("no attribute %r on %r" % (attr, type(obj).__name__))
        # Bound methods must be on the allowlist.
        if callable(value) and not isinstance(value, type):
            if attr not in SAFE_METHODS:
                raise VMError("method %r is not permitted" % attr)
        return value

    def _setattr(self, obj, attr, value):
        if attr.startswith("__"):
            raise VMError("dunder assignment is blocked")
        setattr(obj, attr, value)

    def _call(self, callee, args):
        if isinstance(callee, _BoundFunction):
            return VM(self.p)._invoke(callee._fn, args)
        if callable(callee):
            return callee(*args)
        raise VMError("object is not callable: %r" % (callee,))

    def _call_method(self, obj, attr, args):
        return self._call(self._getattr(obj, attr), args)


def run(mod, host_globals=None):
    prog = PackedProgram(mod, host_globals)
    for name in mod.order:
        prog.functions[name] = mod.functions[name]
    return prog