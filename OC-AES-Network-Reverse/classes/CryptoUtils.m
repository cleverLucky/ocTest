//
//  CryptoUtils.m
//  OC-AES-Network-Reverse
//
//  Created by 程 on 2026/2/21.
//

#import "CryptoUtils.h"

@implementation CryptoUtils

+ (NSData *)aesEncrypt:(NSString *)plainText key:(NSString *)key{
    unsigned char ivBytes[16];
    if (CCRandomGenerateBytes(ivBytes, 16) != 0) {
        NSLog(@"生成随机 IV 失败");
        return nil;
    }
    
    NSData *iv = [NSData dataWithBytes:ivBytes length:16];
    NSData *data = [plainText dataUsingEncoding:NSUTF8StringEncoding];
    if (data.length == 0) {
        NSLog(@"加密失败: 输入文本为空");
        return nil;
    }
    
    size_t bufferSize = data.length + kCCBlockSizeAES128;
    void *buffer = malloc(bufferSize);
    size_t numBytesEncrypted = 0;
    
    CCCryptorStatus cryptStatus = CCCrypt(kCCEncrypt,
                                          kCCAlgorithmAES128,
                                          kCCOptionPKCS7Padding,
                                          [key UTF8String], kCCKeySizeAES128,
                                          iv.bytes,
                                          data.bytes, data.length,
                                          buffer, bufferSize,
                                          &numBytesEncrypted);
    
    NSLog(@"CCCrypt status: %d, 加密后长度: %zu", cryptStatus, numBytesEncrypted);
    
    if (cryptStatus == kCCSuccess) {
        NSData *encrypted = [NSData dataWithBytesNoCopy:buffer length:numBytesEncrypted freeWhenDone:YES];
        
        // 拼接 IV + 密文
        NSMutableData *combined = [NSMutableData data];
        [combined appendData:iv];
        [combined appendData:encrypted];
        
        NSLog(@"加密成功，IV + 密文长度: %lu 字节", (unsigned long)combined.length);
        return combined;
    } else {
        NSLog(@"CCCrypt 加密失败，错误码: %d", cryptStatus);
        free(buffer);
        return nil;
    }
}

+ (NSString *)aesDecrypt:(NSData *)combinedData key:(NSString *)key {
    if (combinedData.length < 16) {
        NSLog(@"解密失败: 数据太短（缺少 IV），长度: %lu", (unsigned long)combinedData.length);
        return nil;
    }
    
    // 提取前 16 字节作为 IV
    NSData *iv = [combinedData subdataWithRange:NSMakeRange(0, 16)];
    NSData *ciphertext = [combinedData subdataWithRange:NSMakeRange(16, combinedData.length - 16)];
    
    NSLog(@"解密 - 提取 IV 长度: %lu 字节", (unsigned long)iv.length);
    NSLog(@"解密 - 提取密文长度: %lu 字节", (unsigned long)ciphertext.length);
    
    if (ciphertext.length % 16 != 0) {
        NSLog(@"密文长度不是 16 的倍数: %lu", (unsigned long)ciphertext.length);
        return nil;
    }
    
    size_t bufferSize = ciphertext.length + kCCBlockSizeAES128;
    void *buffer = malloc(bufferSize);
    size_t numBytesDecrypted = 0;
    
    CCCryptorStatus cryptStatus = CCCrypt(kCCDecrypt,
                                          kCCAlgorithmAES128,
                                          kCCOptionPKCS7Padding,
                                          [key UTF8String], kCCKeySizeAES128,
                                          iv.bytes,
                                          ciphertext.bytes, ciphertext.length,
                                          buffer, bufferSize,
                                          &numBytesDecrypted);
    
    NSLog(@"CCCrypt 解密状态: %d, 解密后长度: %zu", cryptStatus, numBytesDecrypted);
    
    if (cryptStatus == kCCSuccess) {
        NSData *decryptedData = [NSData dataWithBytesNoCopy:buffer length:numBytesDecrypted freeWhenDone:YES];
        NSString *plaintext = [[NSString alloc] initWithData:decryptedData encoding:NSUTF8StringEncoding];
        NSLog(@"解密成功: %@", plaintext);
        return plaintext;
    } else {
        NSLog(@"CCCrypt 解密失败，错误码: %d", cryptStatus);
        free(buffer);
        return nil;
    }
}

+ (NSData *)customEncrypt:(NSString *)plainText key:(NSString *)key {
    if (plainText.length == 0) {
        NSLog(@"customEncrypt 失败: 输入文本为空");
        return nil;
    }
    
    // 第一层：简单 XOR
    NSMutableData *xorData = [NSMutableData data];
    const char *bytes = [plainText UTF8String];
    for (int i = 0; i < plainText.length; i++) {
        char b = bytes[i] ^ 0xAA;
        [xorData appendBytes:&b length:1];
    }
    
    // 第二层：AES 加密（用 16 字节 key）
    NSString *aesKey = @"secretkey1234567";  // 固定 16 字节
    return [self aesEncrypt:[[NSString alloc] initWithData:xorData encoding:NSUTF8StringEncoding] key:aesKey];
}

@end
