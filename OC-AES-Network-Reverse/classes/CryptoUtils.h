//
//  CryptoUtils.h
//  OC-AES-Network-Reverse
//
//  Created by 程 on 2026/2/21.
//

#import <Foundation/Foundation.h>
#import <CommonCrypto/CommonCrypto.h>

@interface CryptoUtils : NSObject

+ (NSData *)aesEncrypt:(NSString *)plainText keyData:(NSData *)keyData;
+ (NSString *)aesDecrypt:(NSData *)cipherData key:(NSString *)key;

+ (NSData *)hybridEncrypt:(NSString *)plainText publicKeyPEM:(NSString *)publicKeyPEM;

// 自定义加密：简单 XOR + AES
+ (NSData *)customEncrypt:(NSString *)plainText key:(NSString *)key;

@end
