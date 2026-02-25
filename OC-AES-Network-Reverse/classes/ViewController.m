//
//  ViewController.m
//  OC-AES-Network-Reverse
//
//  Created by 程 on 2026/2/21.
//

#import "ViewController.h"
#import "CryptoUtils.h"



@implementation ViewController

- (void)viewDidLoad {
    [super viewDidLoad];
    
    self.inputField = [[UITextField alloc] initWithFrame:CGRectMake(50, 100, 300, 40)];
    self.inputField.borderStyle = UITextBorderStyleRoundedRect;
    self.inputField.placeholder = @"输入消息或分数";
    [self.view addSubview:self.inputField];
    
    self.sendButton = [UIButton buttonWithType:UIButtonTypeSystem];
    self.sendButton.frame = CGRectMake(50, 160, 300, 50);
    [self.sendButton setTitle:@"发送加密请求" forState:UIControlStateNormal];
    [self.sendButton addTarget:self action:@selector(sendEncryptedRequest) forControlEvents:UIControlEventTouchUpInside];
    [self.view addSubview:self.sendButton];
}

- (void)sendEncryptedRequest {
    NSString *message = self.inputField.text ?: @"Hello";
    if (message.length == 0) {
        NSLog(@"输入为空，不发送请求");
        return;
    }
    
    NSLog(@"准备加密的消息: '%@'", message);
    static NSString * const kPublicKeyPEM =
    @"-----BEGIN PUBLIC KEY-----\n"
    @"MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAjcaef5sn74xQYcAqBjZc\n"
    @"FJebfDHWQMVRS90mTE8NaQu4iZmjMFSBvnx5gvB5OgjYsFDNd8ZBCxnssWg299Ks\n"
    @"0q+X5g9GCZxiD6oN93H9rkS5Xn+7+QaTaVpD48fmceH4JUI1B4eTMgWQym8/HgOY\n"
    @"pbLPNtTm+R2kJERcCC0SBcn2FKOswDGfOAs7WqpwbhSQMPndYB1Ul45TpQdFz8hB\n"
    @"rYFvnzElmpvamcA3IAv84MLUhOxg5ZGEW3SFVf9eGs6B+7tQoOAsL++lXNl8t23p\n"
    @"+ThmRZdsACszQXYXYRHvaTMCQ68sXSuIxSJIrE1akoXN8t0VhXfV2PjY+ssoWwAq\n"
    @"2QIDAQAB\n"
    @"-----END PUBLIC KEY-----";
    NSData *encryptedData = [CryptoUtils hybridEncrypt:message publicKeyPEM:kPublicKeyPEM];
        if (encryptedData) {
            NSLog(@"加密后总长度 (IV + 密文): %lu 字节", (unsigned long)encryptedData.length);
            
            // 发送
            [self sendPostRequestWithData:encryptedData url:@"http://192.168.0.104:5028/hybrid"];
        } else {
            NSLog(@"加密失败，不发送");
        }
}

- (void)sendPostRequestWithData:(NSData *)data url:(NSString *)urlString {
    if (data == nil || data.length == 0) {
        NSLog(@"发送失败: data 为 nil 或空");
        return;
    }
    
    NSLog(@"开始发送请求: URL = %@", urlString);
    NSLog(@"发送 Body 长度: %lu 字节", (unsigned long)data.length);
    
    NSURL *url = [NSURL URLWithString:urlString];
    if (!url) {
        NSLog(@"URL 无效: %@", urlString);
        return;
    }
    
    NSMutableURLRequest *request = [NSMutableURLRequest requestWithURL:url];
    request.HTTPMethod = @"POST";
    request.HTTPBody = data;
    
    // 推荐加 Content-Type
    [request setValue:@"application/octet-stream" forHTTPHeaderField:@"Content-Type"];
    [request setValue:[NSString stringWithFormat:@"%lu", (unsigned long)data.length] forHTTPHeaderField:@"Content-Length"];
    
    NSLog(@"请求头: Content-Length = %@", request.allHTTPHeaderFields[@"Content-Length"]);
    
    NSURLSessionDataTask *task = [[NSURLSession sharedSession] dataTaskWithRequest:request completionHandler:^(NSData * _Nullable responseData, NSURLResponse * _Nullable response, NSError * _Nullable error) {
        if (error) {
            NSLog(@"请求失败: %@", error.localizedDescription);
            return;
        }
        
        NSHTTPURLResponse *httpResp = (NSHTTPURLResponse *)response;
        NSLog(@"HTTP 状态码: %ld", (long)httpResp.statusCode);
        
        if (responseData) {
            NSString *resp = [[NSString alloc] initWithData:responseData encoding:NSUTF8StringEncoding];
            NSLog(@"服务器响应: %@", resp);
        } else {
            NSLog(@"服务器无响应数据");
        }
    }];
    [task resume];
    NSLog(@"已 resume task");
}

@end
