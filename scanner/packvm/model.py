"""packvm.model - the data model of a packed program.

These two classes are the runtime data structures a decrypted payload is
rebuilt into, so they are needed to EXECUTE a packed module - not just to
compile one. They live here rather than in compiler.py so a shipped client can
carry the VM without carrying the compiler.

compiler.py re-exports both names, so `from packvm.compiler import Function`
keeps working for build-time code.
"""


class Function:
    """One compiled function: params, names, consts and instruction words."""

    def __init__(self, name, params, num_defaults):
        self.name = name
        self.params = params
        self.num_defaults = num_defaults
        self.consts = []
        self.names = []
        self.code = []            # list of (op, arg)
        self.labels = {}          # label -> instruction index
        self.pending = []         # (code_index, label) awaiting resolution
        self.defaults = []

    # -- constant/name interning ---------------------------------------------
    def const(self, value):
        for i, v in enumerate(self.consts):
            if type(v) is type(value) and v == value:
                return i
        self.consts.append(value)
        return len(self.consts) - 1

    def name_idx(self, name):
        if name in self.names:
            return self.names.index(name)
        self.names.append(name)
        return len(self.names) - 1

    def emit(self, op, arg=0):
        self.code.append((op, arg))
        return len(self.code) - 1

    def emit_jump(self, op, label_name):
        """Emit a jump whose target is patched later.

        Resolving the label at emit time is wrong: a forward target is not
        known until the block has been compiled, so the argument must be
        filled in after the fact by resolve_labels().
        """
        idx = self.emit(op, 0)
        self.pending.append((idx, label_name))
        return idx

    def resolve_labels(self):
        for idx, label_name in self.pending:
            op = self.code[idx][0]
            self.code[idx] = (op, self.labels.get(label_name, len(self.code)))

    def label(self, name):
        if name not in self.labels:
            self.labels[name] = len(self.code)
        return self.labels[name]

    def place(self, name):
        """Bind a label to the current instruction index, creating it if needed.

        Creating on demand matters: a jump target that is never explicitly
        placed (for example the end label of an if/else with no else branch)
        must still resolve to the current position rather than raising.
        """
        if name not in self.labels:
            self.labels[name] = len(self.code)
        return self.labels[name]


class Module:
    def __init__(self):
        self.functions = {}       # name -> Function
        self.order = []           # definition order
        self.globals = []         # module-level names
        self.consts = []
        self.entry = []           # module-level statements -> (op, arg)
        self.exports = []         # names re-exported to the host
        self.const_globals = {}   # name -> literal value
        self.imports = {}         # name -> (module, attr) resolved by the loader
        self.host_globals = []    # names the host injects via bind()

    def intern_const(self, value):
        for i, v in enumerate(self.consts):
            if type(v) is type(value) and v == value:
                return i
        self.consts.append(value)
        return len(self.consts) - 1