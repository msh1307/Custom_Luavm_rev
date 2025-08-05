from pwn import *
p = process(['lua', 'l.lua'])
lines = '''\
s='function gen(x) local aops = function(...)local a,b,c,d,e,f1 = ...;local n,i,j=42,-3,1.5;local big = "x"..("y"):rep(260);local t={k=1};'
s=s..'t.k = t.k+1;local self = setmetatable({v=10},{__add=function(x,y)return 0 end,__len=function()return 7 end})self:v();a,b=b,a;a=a+4;'
s=s..'b = b  - 3;a= a* 2; a = a % 5;a= a ^ 2; a = a / 7;a= a // 2;a= a &  3; a = a | 4;a= a ~  1; a = a >> 1;a= a << 1;a= (a+b)~(b-c);'
s=s..'a= a * b % 5 ^ 2;a= a / b // 1;a= a & b|1 >> 1 << 1; a= -a; a = ~a;a = not a;local s = #self;local r = ("x"..c):rep(2) .. big;(function() local up = {}; return function() up[1] = 1 end end)()(); local t = {1,2,3};'
s=s..'if a==b then a=a+1;elseif a<b then a=a-1;elseif a<=b then a=a*2 end;if a==1 then ::skip:: else ::skip:: end;for k=1,3 do a=a+k end;local bbb = true; local ccc=true and false or true;'
s=s..'for k,v in pairs(t) do break end;repeat a=a-1 until a<0;local x,ok = pcall(print, r) return x and a or b;end;local fn = function()local uv;(function() uv=nil end)()end;local function tail() return tail() end;tail();end'
(loadstring or load)(s)()
'''
for line in lines.split('\n'):
    p.sendlineafter('>', line)
p.sendlineafter('>', 'print(string.dump(gen))')
p.recv()
sleep(0.3)
rv = p.recv()
print(hexdump(rv,0x10))
with open('./cmp_org', 'wb') as f:
    f.write(rv)

p.close()

# data = '''\
# '''

# lines = data.split('\n')
# final_data = ''
# for line in lines:
#     sp = line.split('  ')
#     final_data += sp[1] + '\n'

# cmp_re = bytes.fromhex(final_data)
# with open('cmp_re', 'wb') as f:
#     f.write(cmp_re)
