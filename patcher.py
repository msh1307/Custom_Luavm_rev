# sbox =  {3: 44, 26: 38, 22: 45, 39: 1, 31: 12, 9: 36, 23: 29, 38: 11, 40: 10, 41: 7, 4: 13, 16: 6, 19: 0, 25: 14, 14: 15, 42: 16, 30: 17, 6: 18, 15: 19, 34: 20, 10: 21, 44: 22, 32: 24, 12: 23, 13: 25, 11: 26, 24: 27, 0: 28, 8: 31, 33: 30, 5: 32, 27: 33, 28: 40, 46: 39, 45: 41, 36: 42, 35: 34, 20: 35, 7: 4, 21: 9}
# sbox =  {3: 44, 19: 0, 9: 36, 26: 38, 22: 45, 39: 1, 31: 12, 23: 29, 38: 11, 40: 10, 41: 7, 4: 13, 16: 6, 25: 14, 14: 15, 42: 16, 30: 17, 6: 18, 15: 19, 34: 20, 10: 21, 44: 22, 32: 24, 12: 23, 13: 25, 11: 26, 24: 27, 0: 28, 8: 31, 33: 30, 5: 32, 27: 33, 28: 40, 46: 39, 45: 41, 36: 42, 35: 34, 20: 35, 7: 4, 21: 9, 37: 5, 2: 37}
# sbox =  {3: 44, 19: 0, 9: 36, 26: 38, 22: 45, 39: 1, 31: 12, 23: 29, 38: 11, 40: 10, 41: 7, 4: 13, 16: 6, 25: 14, 14: 15, 42: 16, 30: 17, 6: 18, 15: 19, 34: 20, 10: 21, 44: 22, 32: 24, 12: 23, 13: 25, 11: 26, 24: 27, 0: 28, 8: 31, 33: 30, 5: 32, 27: 33, 28: 40, 46: 39, 18: 3, 45: 41, 36: 42, 35: 34, 20: 35, 7: 4, 21: 9, 37: 5, 2: 37}
# LOADKX SETTABUP SETLIST EXTRAARG
sbox =  {3: 44, 19: 0, 9: 36, 26: 38, 22: 45, 39: 1, 31: 12, 23: 29, 38: 11, 40: 10, 41: 7, 4: 13, 16: 6, 25: 14, 14: 15, 42: 16, 30: 17, 6: 18, 15: 19, 34: 20, 10: 21, 44: 22, 32: 24, 12: 23, 13: 25, 11: 26, 24: 27, 0: 28, 29: 43, 8: 31, 33: 30, 5: 32, 27: 33, 28: 40, 46: 39, 18: 3, 45: 41, 36: 42, 35: 34, 20: 35, 1: 8, 7: 4, 21: 9, 37: 5, 2: 37}
# LOADKX EXTRAARG 
OPS = [
    "MOVE", "LOADK", "LOADKX", "LOADBOOL", "LOADNIL", "GETUPVAL",
    "GETTABUP", "GETTABLE", "SETTABUP", "SETUPVAL", "SETTABLE",
    "NEWTABLE", "SELF", "ADD", "SUB", "MUL", "MOD", "POW", "DIV", "IDIV",
    "BAND", "BOR", "BXOR", "SHL", "SHR", "UNM", "BNOT", "NOT", "LEN",
    "CONCAT", "JMP", "EQ", "LT", "LE", "TEST", "TESTSET", "CALL",
    "TAILCALL", "RETURN", "FORLOOP", "FORPREP", "TFORCALL", "TFORLOOP",
    "SETLIST", "CLOSURE", "VARARG", "EXTRAARG"
]
# LOADKX EXTRAARG SETTABUP SETLIST
import sys, struct, pathlib

MAGIC = b'\x1bLua'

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
        if n > 0:
            r.read(n-1)
        elif n == 0:
            pass
        r.skip(4+4)
    for _ in range(r.u32()):
        n = r.u8()
        if n > 0:
            r.read(n-1)
        elif n == 0:
            pass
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

def main(p):
    data = pathlib.Path(p).read_bytes()
    pdata = bytearray(data)
    pos, pidx, found = 0, 0, False
    pe = []
    while True:
        nxt = data.find(MAGIC, pos)
        if nxt == -1: break
        protos = parse_chunk(data, nxt)
        if protos:
            found = True
            for off, code in protos:
                pidx += 1
                pe.append({
                    'pidx' : pidx, 
                    'off' : off,
                    'code' : code,
                })
            pos = nxt + 4
        else:
            pos = nxt + 1
    assert found == True
    # print(pe)
    for i in pe:
        for pc, c in enumerate(i['code']):
            if c&0x3f in sbox.keys():
                pdata[i['off'] + 4*pc] = c&0xc0 | sbox[c&0x3f]
            else:
                print(c&0x3f)
    # print(bytes(pdata))
    with open('./out', 'wb') as f:
        f.write(bytes(pdata))


if __name__ == '__main__':
    main(sys.argv[1])