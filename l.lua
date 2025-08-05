local debug = require('debug')

function test_func(x, y)
    print("Before entering debug:", sum)
    
    debug.debug() 
	
    local sum = x + y
    
    print("After exiting debug:", sum)
end

test_func(10, 20)