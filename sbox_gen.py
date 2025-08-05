import sys, struct, pathlib

MAGIC = b'\x1bLua'

OPS = [
    "MOVE", "LOADK", "LOADKX", "LOADBOOL", "LOADNIL", "GETUPVAL",
    "GETTABUP", "GETTABLE", "SETTABUP", "SETUPVAL", "SETTABLE",
    "NEWTABLE", "SELF", "ADD", "SUB", "MUL", "MOD", "POW", "DIV", "IDIV",
    "BAND", "BOR", "BXOR", "SHL", "SHR", "UNM", "BNOT", "NOT", "LEN",
    "CONCAT", "JMP", "EQ", "LT", "LE", "TEST", "TESTSET", "CALL",
    "TAILCALL", "RETURN", "FORLOOP", "FORPREP", "TFORCALL", "TFORLOOP",
    "SETLIST", "CLOSURE", "VARARG", "EXTRAARG"
]

class R:
    def __init__(self, data, pos=0): self.d, self.o = data, pos
    def at(self): return self.o
    def read(self, n): b = self.d[self.o:self.o+n]; self.o += n; return b
    def u8 (self): v, = struct.unpack_from('<B', self.d, self.o); self.o+=1; return v
    def u32(self): v, = struct.unpack_from('<I', self.d, self.o); self.o+=4; return v
    def u64(self): v, = struct.unpack_from('<Q', self.d, self.o); self.o+=8; return v
    def skip(self, n): self.o += n
    def strp(self, sz):
        n = self.u32() if sz == 4 else self.u64()
        if n == 0: return ""
        s = self.read(n-1).decode('utf-8', 'replace')
        # self.skip(1)
        return s

'''
static TString *LoadString (LoadState *S, Proto *p) {
  lua_State *L = S->L;
  size_t size = LoadByte(S);
  TString *ts;
  if (size == 0xFF)
    LoadVar(S, size);
  if (size == 0)
    return NULL;
  else if (--size <= LUAI_MAXSHORTLEN) {  /* short string? */
    char buff[LUAI_MAXSHORTLEN];
    LoadVector(S, buff, size);
    ts = luaS_newlstr(L, buff, size);
  }
  else {  /* long string */
    ts = luaS_createlngstrobj(L, size);
    setsvalue2s(L, L->top, ts);  /* anchor it ('loadVector' can GC) */
    luaD_inctop(L);
    LoadVector(S, getstr(ts), size);  /* load directly in final place */
    L->top--;  /* pop string */
  }
  luaC_objbarrier(L, p, ts);
  return ts;
}
'''
def read_proto(r, sizet_sz):
    out = []
    tmp_sz = r.u8()
    if (tmp_sz == 0xff):
        _src = r.strp(sizet_sz)
    else:
        r.read(tmp_sz)
    r.skip(4+4)           # linedefined / lastline
    r.skip(1+1+1)         # nparams / is_vararg / maxstack

    ncode   = r.u32()
    # print(ncode)
    code_of = r.at()
    words   = list(struct.iter_unpack('<I', r.read(4*ncode)))
    out.append((code_of, [w[0] for w in words]))
    # --- constants ----------------------------------------------------------
    nconst = r.u32()
    for _ in range(nconst):
        tag = r.u8()
        tmod = tag & 0x3F               # mask out variant bits (5.4 style)
        if tmod in (0,):                # NIL
            pass
        elif tmod in (1,):              # BOOLEAN
            r.u8()
        elif tmod in (3,):              # NUMBER (float, 5.1‑5.3)
            r.u64()
        elif tmod in (0x13,):           # INTEGER (5.3/5.4)
            r.u64()
        elif tmod in (4, 0x14):         # STRING short/long
            tmp_sz = r.u8()
            if (tmp_sz == 0xff):
                r.strp(sizet_sz)
            else:
                assert tmp_sz > 0
                r.read(tmp_sz-1)
        else:
            raise ValueError(f"unknown const tag {tag:#x}")
    r.skip(r.u32() * 2)

    n = r.u32()
    for _ in range(n):
        out.extend(read_proto(r, sizet_sz))
    r.skip(4 * r.u32())
    for _ in range(r.u32()):
        n = r.u8()
        assert n > 0
        r.read(n-1)
        r.skip(4+4)
    for _ in range(r.u32()):
        n = r.u8()
        assert n > 0
        r.read(n-1)
    return out


def parse_chunk(data, base):
    r = R(data, base)
    r.skip(4)      
    ver   = r.u8()          
    _fmt  = r.u8()               
    r.skip(6)         
    cnt_sz   = r.u8()            
    sizet_sz = r.u8()            
    inst_sz  = r.u8()       
    li_sz    = r.u8()
    ln_sz    = r.u8()
    assert inst_sz == 4, f"expected 4, got {inst_sz}"
    r.skip(li_sz)                  # LUAC_INT test value
    r.skip(ln_sz)                  # LUAC_NUM test value
    r.read(1) # idk
    return read_proto(r, sizet_sz)

def dump(idx, off, instrs):
    print(f"\n[Proto {idx}]  file_off 0x{off:08X}   instrs {len(instrs)}")
    for pc, w in enumerate(instrs):
        print(w&0x3f)
        print(f'opcode : {OPS[w&0x3f]}')
        # print(f"  {pc:04d}: {w:08X}")

def cmp_code(re, org): # reverse opcode shuffling
    sbox = {}
    for pc, w in enumerate(org['code']):
        r = re['code'][pc]
        if r&0x3f not in sbox.keys():
            sbox[r&0x3f] = w&0x3f
            print(OPS[w&0x3f], '-> ', OPS[r&0x3f])
    return sbox

def main(remote, default):
    data = pathlib.Path(default).read_bytes()
    pos, pidx, found = 0, 0, False

    de = []
    while True:
        nxt = data.find(MAGIC, pos)
        if nxt == -1: break
        protos = parse_chunk(data, nxt)
        if protos:
            found = True
            for off, code in protos:
                pidx += 1
                # dump(pidx, off, code)
                de.append({
                    'pidx' : pidx, 
                    'off' : off,
                    'code' : code,
                })
            pos = nxt + 4
        else:
            pos = nxt + 1
    assert found == True
    data = pathlib.Path(default).read_bytes()
    pos, pidx, found = 0, 0, False

    re = []
    data = pathlib.Path(remote).read_bytes()
    pos, pidx, found = 0, 0, False
    while True:
        nxt = data.find(MAGIC, pos)
        if nxt == -1: break
        protos = parse_chunk(data, nxt)
        if protos:
            found = True
            for off, code in protos:
                pidx += 1
                # dump(pidx, off, code)
                re.append({
                    'pidx' : pidx, 
                    'off' : off,
                    'code' : code,
                })
            pos = nxt + 4
        else:
            pos = nxt + 1
    assert found == True
    
    assert len(de) == len(re)
    sbox = {}
    for i in range(len(de)):
        assert de[i]['pidx'] == re[i]['pidx']
        assert de[i]['off'] == re[i]['off']
        print(de[i]['off'])
        t = cmp_code(re[i], de[i])
        for k in t:
            if k not in sbox.keys():
                sbox[k] = t[k]
    print('sbox = ', sbox)

if __name__ == "__main__":
    # remote binary, host binary(default)
    main(sys.argv[1], sys.argv[2])
