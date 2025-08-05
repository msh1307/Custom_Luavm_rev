function lua_vm_hook(guess_offset, binary) {
    const identifiers = {
        '_G' : ['assert'],
        'package' : ['loadlib'],
        'coroutine' : ['create'], 
        'table' : ['concat'],
        'debug' : ['debug', 'getuservalue', 'gethook'],
        'io' : ['close'],
        'math' : ['abs'],
        'os' : ['clock'],
        'string' : ['byte'],
        'utf8' : ['offset'],
    }
    const gots = {
        'fgets' : 0x41E250,
        'fputs' : 0x41E260,
        'fprintf' : 0x41E658,
        'fwrite' : 0x41E2D8,
        'base' : 0x41E000,
    }
    let libs = {};
    const LIMIT = 0x2000/0x8; // parse limit

    const INT_CUR_OFF = 0x100;
    const INT_TMP_OFF = 0x108;
    const INT_BUF_OFF = 0x200;

    function parse_ftable(addr) {
        let ret = {};
        let v;
        while (true) {
            v = addr.readPointer();
            if (v == 0)
                break;
            try {
                let f = v.readUtf8String();
                let a = addr.add(8).readPointer()
                if (a == 0)
                    break;
                ret[f] = a;
            } catch {}
            addr = addr.add(0x10);
        }
        return ret;
    }

    function debug_before(addr) {
        function parse_output(addr, l) {
            let strs = [];
            let i = 0;
            while (true) {
                let str = addr.add(i).readUtf8String();
                i += str.length;
                strs.push(str);
                if (i >= l)
                    break;
                i += 1;
            }
            return strs;
        }

        console.log('debug_before()');
        Interceptor.attach(addr, {
            onEnter : function (args) {
                // hexdump -> sbox_gen.py -> patcher.py
                // let commands = [
                //     `s='function gen(x) local aops = function(...)local a,b,c,d,e,f1 = ...;local n,i,j=42,-3,1.5;local big = "x"..("y"):rep(260);local t={k=1};'`,
                //     `s=s..'t.k = t.k+1;local self = setmetatable({v=10},{__add=function(x,y)return 0 end,__len=function()return 7 end})self:v();a,b=b,a;a=a+4;'`,
                //     `s=s..'b = b  - 3;a= a* 2; a = a % 5;a= a ^ 2; a = a / 7;a= a // 2;a= a &  3; a = a | 4;a= a ~  1; a = a >> 1;a= a << 1;a= (a+b)~(b-c);'`,
                //     `s=s..'a= a * b % 5 ^ 2;a= a / b // 1;a= a & b|1 >> 1 << 1; a= -a; a = ~a;a = not a;local s = #self;local r = ("x"..c):rep(2) .. big;(function() local up = {}; return function() up[1] = 1 end end)()(); local t = {1,2,3};'`,
                //     `s=s..'if a==b then a=a+1;elseif a<b then a=a-1;elseif a<=b then a=a*2 end;if a==1 then ::skip:: else ::skip:: end;for k=1,3 do a=a+k end;local bbb = true; local ccc=true and false or true;'`,
                //     `s=s..'for k,v in pairs(t) do break end;repeat a=a-1 until a<0;local x,ok = pcall(print, r) return x and a or b;end;local fn = function()local uv;(function() uv=nil end)()end;local function tail() return tail() end;tail();end'`,
                //     `(loadstring or load)(s)()`,
                //     `print(string.dump(gen))`,
                //     'cont'
                // ]; // print(type(_21)) print(debug.traceback())
                let commands = [
                    `print(_xUY())`,
                    'cont'
                ]; // print(type(_21)) print(debug.traceback())
                let l = 0;
                for (let i = 0; i < commands.length; i+=1) {
                    new_fgets.add(INT_BUF_OFF + l).writeUtf8String(commands[i] + '\n\x00');
                    l += commands[i].length + 2;
                }
                console.log(hexdump(new_fgets.add(INT_BUF_OFF), { length: 0x100, ansi: true }));
                const lua_state = args[0];
                console.log('lua_state =', lua_state);
                bin.base.add(gots.fputs).writePointer(new_fputs);
                bin.base.add(gots.fgets).writePointer(new_fgets);
                bin.base.add(gots.fprintf).writePointer(new_fprintf);
                bin.base.add(gots.fwrite).writePointer(new_fwrite);
                debugf(lua_state);
                bin.base.add(gots.fwrite).writePointer(org_fwrite);
                bin.base.add(gots.fprintf).writePointer(org_fprintf);
                bin.base.add(gots.fgets).writePointer(org_fgets);
                bin.base.add(gots.fputs).writePointer(org_fputs);
                console.log('debugf() called');
                console.log(parse_output(new_fputs.add(INT_BUF_OFF), new_fputs.add(INT_CUR_OFF).readU64()));
                // console.log(hexdump(new_fgets.add(INT_CUR_OFF), { length: 0x20, ansi: true })); // var dump

                console.log(hexdump(new_fprintf.add(INT_BUF_OFF), { length: 0x20, ansi: true })); 
                console.log(new_fprintf.add(INT_BUF_OFF).readUtf8String()); // fprintf buf dump

                // console.log(parse_output(new_fwrite.add(INT_BUF_OFF), new_fwrite.add(INT_CUR_OFF).readU64()));
                console.log(hexdump(new_fwrite.add(INT_BUF_OFF), { length: 0x1000, ansi: true })); // used for function bytecode dump
            }
        });
    }

    const bin = Process.getModuleByName(binary);

    let addr = bin.base.add(guess_offset);
    let v, str;
    console.log("try parsing ...");
    for (var i = 0; i < LIMIT; i+=1) {
        v = addr.readU64();
        if (v == 0) {
            addr = addr.add(8);
            continue;
        }
        v = ptr(v);
        try {
            str = v.readUtf8String();
            for (const key in identifiers) {
                let matched = 1;
                const p = addr;
                for (let match_idx = 0; match_idx < identifiers[key].length; match_idx+=1) {
                    if (str == identifiers[key][match_idx]) {
                        // console.log(addr.sub(bin.base), key);
                        addr = addr.add(0x10);
                        v = addr.readU64();
                        v = ptr(v);
                        str = v.readUtf8String();
                    }
                    else {
                        matched = 0;
                        break;
                    }
                }
                if (matched) {
                    if (libs[key]) {
                        libs[key].push(p);
                    }
                    else {
                        libs[key] = [p];
                    }
                }
                
            }
        } catch {}
        addr = addr.add(8);
    }
    // console.log(JSON.stringify(libs));
    // console.log(JSON.stringify(parse_ftable(libs['_G'][0])));

    let loaded = {};
    for (const lib in libs) {
        for (const it in libs[lib]) {
            let p = parse_ftable(libs[lib][it]);
            if (loaded[lib])
                loaded[lib].push(p);
            else 
                loaded[lib] = [p];
        }
    }
    console.log(JSON.stringify(loaded));
    
    const libc = Process.getModuleByName('libc.so');
    const mmap = new NativeFunction(libc.getExportByName('mmap'), 'pointer', ['pointer', 'size_t', 'int', 'int', 'int', 'size_t']);
    const memcpy = libc.getExportByName('memcpy');
    const strlen = libc.getExportByName('strlen');

    const org_fgets = bin.base.add(gots.fgets).readPointer();
    const org_fputs = bin.base.add(gots.fputs).readPointer(); 
    const org_fprintf = bin.base.add(gots.fprintf).readPointer();
    const org_fwrite = bin.base.add(gots.fwrite).readPointer();

    // Memory.alloc is buggy
    const new_fputs = mmap(ptr(0), 0x1000, 0x7, 0x22, -1, 0); // debug> hook
    console.log('new_fputs =', new_fputs);
    const new_fgets = mmap(ptr(0), 0x3000, 0x7, 0x22, -1, 0); // shellcommand hook
    console.log('new_fgets =', new_fgets);
    const new_fprintf = mmap(ptr(0), 0x3000, 0x7, 0x22, -1, 0); // return logging hook
    console.log('new_fprintf =', new_fprintf);
    const new_fwrite = mmap(ptr(0), 0x1000, 0x7, 0x22, -1, 0); // print hook
    console.log('new_fwrite =', new_fwrite);
    
    // Interceptor ignores frida internal thread call
    Memory.patchCode(new_fputs, INT_CUR_OFF, code => {
        const cw = new Arm64Writer(code);

        cw.putSubRegRegImm('sp', 'sp', 16);
        cw.putStrRegRegOffset('x30', 'sp', 0);

        cw.putLdrRegAddress('x1', new_fputs.add(INT_TMP_OFF));
        cw.putStrRegRegOffset('x0', 'x1', 0x0);
        cw.putLdrRegAddress('x16', strlen);
        cw.putBlrReg('x16');

        cw.putLdrRegAddress('x2', new_fputs.add(INT_CUR_OFF));
        cw.putLdrRegRegOffset('x1', 'x2', 0x0)
        cw.putMovRegReg('x8', 'x1');
        cw.putAddRegRegReg('x1', 'x1', 'x0');
        cw.putAddRegRegImm('x1', 'x1', 1);
        cw.putStrRegRegOffset('x1', 'x2', 0x0);
        
        cw.putMovRegReg('x2', 'x0');
        cw.putLdrRegAddress('x1', new_fputs.add(INT_TMP_OFF));
        cw.putLdrRegRegOffset('x1', 'x1', 0x0)
        cw.putLdrRegAddress('x0', new_fputs.add(INT_BUF_OFF));
        cw.putAddRegRegReg('x0', 'x8', 'x0');
        cw.putLdrRegAddress('x16', memcpy);
        cw.putBlrReg('x16');
        cw.putLdrRegU64('x0', 0);

        cw.putLdrRegRegOffset('x30', 'sp', 0);
        cw.putAddRegRegImm('sp', 'sp', 16);
        cw.putBrReg('x30');
        cw.flush();
    });

    Memory.patchCode(new_fgets, INT_CUR_OFF, code => {
        const cw = new Arm64Writer(code);
        
        cw.putSubRegRegImm('sp', 'sp', 16);
        cw.putStrRegRegOffset('x30', 'sp', 0);

        cw.putLdrRegAddress('x1', new_fgets.add(INT_TMP_OFF));
        cw.putStrRegRegOffset('x0', 'x1', 0x0);

        cw.putLdrRegAddress('x0', new_fgets.add(INT_BUF_OFF));
        cw.putLdrRegAddress('x2', new_fgets.add(INT_CUR_OFF));
        cw.putLdrRegRegOffset('x1', 'x2', 0x0)
        cw.putAddRegRegReg('x0', 'x1', 'x0');

        cw.putLdrRegAddress('x16', strlen);
        cw.putBlrReg('x16');
        
        cw.putLdrRegAddress('x2', new_fgets.add(INT_CUR_OFF));
        cw.putLdrRegRegOffset('x1', 'x2', 0x0)
        cw.putMovRegReg('x8', 'x1');
        cw.putAddRegRegReg('x1', 'x1', 'x0');
        cw.putAddRegRegImm('x1', 'x1', 1);
        cw.putStrRegRegOffset('x1', 'x2', 0x0);

        cw.putMovRegReg('x2', 'x0');
        cw.putAddRegRegImm('x2', 'x2', 1); // null term
        cw.putLdrRegAddress('x0', new_fgets.add(INT_BUF_OFF));
        cw.putAddRegRegReg('x1', 'x8', 'x0');
        cw.putLdrRegAddress('x0', new_fgets.add(INT_TMP_OFF));
        cw.putLdrRegRegOffset('x0', 'x0', 0x0)
        cw.putLdrRegAddress('x16', memcpy);
        cw.putBlrReg('x16');

        cw.putLdrRegU64('x0', 0xfa);
        cw.putLdrRegRegOffset('x30', 'sp', 0);
        cw.putAddRegRegImm('sp', 'sp', 16);
        cw.putBrReg('x30');
        cw.flush();
    });

    Memory.patchCode(new_fprintf, INT_CUR_OFF, code => { // fprintf((FILE *)((char *)&_sF + 304), "%s\n", v4);
        const cw = new Arm64Writer(code);

        cw.putSubRegRegImm('sp', 'sp', 16);
        cw.putStrRegRegOffset('x30', 'sp', 0);

        cw.putLdrRegAddress('x1', new_fprintf.add(INT_TMP_OFF));
        cw.putStrRegRegOffset('x2', 'x1', 0x0);
        cw.putMovRegReg('x0', 'x2');
        cw.putLdrRegAddress('x16', strlen);
        cw.putBlrReg('x16');
        
        cw.putMovRegReg('x2', 'x0');
        cw.putLdrRegAddress('x1', new_fprintf.add(INT_TMP_OFF));
        cw.putLdrRegRegOffset('x1', 'x1', 0x0)
        cw.putLdrRegAddress('x0', new_fprintf.add(INT_BUF_OFF));
        cw.putLdrRegAddress('x16', memcpy);
        cw.putBlrReg('x16');

        cw.putLdrRegU64('x0', 0x0);
        cw.putLdrRegRegOffset('x30', 'sp', 0);
        cw.putAddRegRegImm('sp', 'sp', 16);
        cw.putBrReg('x30');
        cw.flush();
    });

    Memory.patchCode(new_fwrite, INT_CUR_OFF, code => { // fwrite(v15, 1u, n, (FILE *)&_sF.__pad1);
        const cw = new Arm64Writer(code);

        cw.putSubRegRegImm('sp', 'sp', 16);
        cw.putStrRegRegOffset('x30', 'sp', 0);

        cw.putLdrRegAddress('x4', new_fwrite.add(INT_CUR_OFF));
        cw.putLdrRegRegOffset('x1', 'x4', 0x0);
        cw.putMovRegReg('x8', 'x1');
        cw.putAddRegRegReg('x1', 'x1', 'x2');
        cw.putAddRegRegImm('x1', 'x1', 1); // null term
        cw.putStrRegRegOffset('x1', 'x4', 0x0);

        cw.putMovRegReg('x1', 'x0');
        cw.putLdrRegAddress('x0', new_fwrite.add(INT_BUF_OFF));
        cw.putAddRegRegReg('x0', 'x8', 'x0');
        cw.putLdrRegAddress('x16', memcpy);
        cw.putBlrReg('x16');

        cw.putLdrRegU64('x0', 0);
        cw.putLdrRegRegOffset('x30', 'sp', 0);
        cw.putAddRegRegImm('sp', 'sp', 16);
        cw.putBrReg('x30');
        cw.flush();
    });

    console.log(hexdump(new_fputs, { length: 0x100, ansi: true }));
    console.log(hexdump(new_fgets, { length: 0x100, ansi: true }));
    console.log(hexdump(new_fprintf, { length: 0x100, ansi: true }));

    const dbg = loaded['debug'][0].debug;
    const debugf = new NativeFunction(dbg, 'uint64', ['pointer']);
    console.log('debug.debug() =', debugf);

    Memory.protect(bin.base.add(gots.base), 0x1000, 'rw');



    // Hook points
    // debug_before(loaded['math'][0].random); // Luavm Hook point
    // debug_before(loaded['string'][0].format); // Luavm Hook point
    // debug_before(bin.base.add(0x0F7A8C));
    debug_before(loaded['_G'][0].tostring); // Luavm Hook point
}

/*
__int64 __fastcall sub_1FEC04(__int64 a1)
{
  __int64 v2; // x0
  const char *v3; // x0
  char s[252]; // [xsp+Ch] [xbp-154h] BYREF
  __int64 v6; // [xsp+108h] [xbp-58h]

  v6 = *(_QWORD *)(_ReadStatusReg(TPIDR_EL0) + 40);
  fputs("lua_debug> ", (FILE *)((char *)&_sF + 304));
  fflush((FILE *)((char *)&_sF + 304));
  while ( fgets(s, 250, &_sF) )
  {
    if ( !strcmp(s, "cont\n") )
      break;
    v2 = sub_2B7498(s);
    if ( (unsigned int)sub_1A271C(a1, s, v2, "=(debug command)", 0) || (unsigned int)sub_1A0B8C(a1, 0, 0, 0, 0, 0) )
    {
      v3 = (const char *)sub_19FDFC(a1, 0xFFFFFFFFLL, 0);
      fprintf((FILE *)((char *)&_sF + 304), "%s\n", v3);
      fflush((FILE *)((char *)&_sF + 304));
    }
    sub_19F858(a1, 0);
    fputs("lua_debug> ", (FILE *)((char *)&_sF + 304));
    fflush((FILE *)((char *)&_sF + 304));
  }
  return 0;
}
*/