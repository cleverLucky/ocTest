// var module = Process.getModuleByName("libcommonCrypto.dylib");
// console.log("[*] 扫描模块:", module.name);
// console.log("[*] 基址:", module.base);

// // 枚举所有导出符号
// console.log("\n[*] 枚举导出符号:");
// var found = false;
// module.enumerateExports().forEach(function(exp) {
//     if (exp.name.indexOf('Crypt') !== -1 || 
//         exp.name.indexOf('crypt') !== -1 ||
//         exp.name.indexOf('CCC') !== -1) {
//         console.log("  找到:", exp.name, "->", exp.address);
//         found = true;
//     }
// });

// if (!found) {
//     console.log("\n[-] 导出符号中没有找到 Crypt 相关函数");
// }

// // 尝试枚举所有符号（可能更全面）
// console.log("\n[*] 枚举所有符号:");
// found = false;
// try {
//     module.enumerateSymbols().forEach(function(sym) {
//         if (sym.name.indexOf('Crypt') !== -1 || 
//             sym.name.indexOf('crypt') !== -1 ||
//             sym.name.indexOf('CCC') !== -1) {
//             console.log("  找到:", sym.name, "->", sym.address);
//             found = true;
//         }
//     });
// } catch (e) {
//     console.log("枚举所有符号失败:", e);
// }

// if (!found) {
//     console.log("\n[!] 警告: 在 libcommonCrypto.dylib 中找不到任何 Crypt 相关符号");
//     console.log("[!] 这可能是因为符号表被完全剥离了");
// }

// 文件名: cccrypt_simple.js
var module = Process.getModuleByName("libcommonCrypto.dylib");
console.log("[*] 模块:", module.name, "基址:", module.base);

// 最简单的 hex 转换函数
function toHex(ptr, length) {
    if (!ptr || ptr.isNull() || length <= 0) return "null";
    try {
        var result = "";
        for (var i = 0; i < length; i++) {
            var byte = ptr.add(i).readU8();
            result += ('0' + byte.toString(16)).slice(-2);
        }
        return result;
    } catch (e) {
        return "读取失败: " + e;
    }
}

// 尝试作为字符串读取
function tryAsString(ptr, length) {
    if (!ptr || ptr.isNull() || length <= 0) return "";
    try {
        var str = "";
        for (var i = 0; i < Math.min(length, 64); i++) {
            var c = ptr.add(i).readU8();
            if (c >= 0x20 && c <= 0x7E) { // 可打印ASCII
                str += String.fromCharCode(c);
            } else {
                str += ".";
            }
        }
        return str;
    } catch (e) {
        return "";
    }
}

// 找到 CCCrypt 地址
var cccrypt_addr = null;
module.enumerateExports().forEach(function(exp) {
    if (exp.name === "CCCrypt") {
        cccrypt_addr = exp.address;
        console.log("[+] 找到 CCCrypt 导出符号:", exp.name, "->", exp.address);
    }
});

if (cccrypt_addr) {
    Interceptor.attach(cccrypt_addr, {
        onEnter: function(args) {
            // 保存所有参数
            this.op = args[0].toInt32();
            this.alg = args[1].toInt32();
            this.options = args[2].toInt32();
            this.keyPtr = args[3];
            this.keyLen = args[4].toInt32();
            this.ivPtr = args[5];
            this.dataInPtr = args[6];
            this.dataInLen = args[7].toInt32();
            this.dataOutPtr = args[8];
            this.dataOutMovedPtr = args[10];  // 注意：这是指针，指向实际输出长度

            console.log("\n" + "=".repeat(60));
            console.log("CCCrypt 调用 - " + new Date().toLocaleTimeString());
            console.log("=".repeat(60));

            // 操作
            var opStr = this.op === 0 ? "加密" : this.op === 1 ? "解密" : "未知";
            console.log("操作:", opStr, "(", this.op, ")");

            // 算法
            var algMap = ["AES", "DES", "3DES", "CAST", "RC4", "RC2", "Blowfish"];
            var algStr = this.alg < algMap.length ? algMap[this.alg] : "未知";
            console.log("算法:", algStr, "(", this.alg, ")");

            // 选项
            var optionsStr = [];
            if (this.options & 0x0001) optionsStr.push("PKCS7");
            if (this.options & 0x0002) optionsStr.push("ECB");
            console.log("选项: 0x" + this.options.toString(16), optionsStr.join("|"));

            // 密钥
            if (this.keyPtr && !this.keyPtr.isNull() && this.keyLen > 0) {
                console.log("密钥长度:", this.keyLen, "字节");
                console.log("密钥 HEX:", toHex(this.keyPtr, this.keyLen));
                var keyStr = tryAsString(this.keyPtr, this.keyLen);
                if (keyStr.length > 0) console.log("密钥 ASCII:", keyStr);
            } else {
                console.log("密钥: 无");
            }

            // IV
            if (this.ivPtr && !this.ivPtr.isNull()) {
                console.log("IV HEX:", toHex(this.ivPtr, 16));
                var ivStr = tryAsString(this.ivPtr, 16);
                if (ivStr.length > 0) console.log("IV ASCII:", ivStr);
            } else {
                console.log("IV: 无");
            }

            // 输入数据
            if (this.dataInPtr && !this.dataInPtr.isNull() && this.dataInLen > 0) {
                console.log("输入数据长度:", this.dataInLen, "字节");
                var displayLen = Math.min(64, this.dataInLen);
                console.log("输入数据 HEX (前" + displayLen + "字节):", toHex(this.dataInPtr, displayLen));
                var inStr = tryAsString(this.dataInPtr, displayLen);
                if (inStr.length > 0) console.log("输入数据 ASCII (前" + displayLen + "字节):", inStr);
            } else {
                console.log("输入数据: 无");
            }
        },

        onLeave: function(retval) {
            var status = retval.toInt32();
            console.log("\n返回值:", status, status === 0 ? "(成功)" : "(失败)");

            if (status === 0 && this.dataOutMovedPtr && !this.dataOutMovedPtr.isNull()) {
                try {
                    var outLen = this.dataOutMovedPtr.readUInt();
                    console.log("实际输出长度:", outLen, "字节");

                    if (this.dataOutPtr && !this.dataOutPtr.isNull() && outLen > 0) {
                        var displayLen = Math.min(64, outLen);
                        console.log("输出数据 HEX (前" + displayLen + "字节):", toHex(this.dataOutPtr, displayLen));
                        var outStr = tryAsString(this.dataOutPtr, displayLen);
                        if (outStr.length > 0) console.log("输出数据 ASCII (前" + displayLen + "字节):", outStr);
                    }
                } catch (e) {
                    console.log("读取输出长度失败:", e);
                }
            }

            console.log("=".repeat(60) + "\n");
        }
    });

    console.log("[*] CCCrypt Hook 已安装，等待调用...");
} else {
    console.log("[-] 找不到 CCCrypt 符号");
}