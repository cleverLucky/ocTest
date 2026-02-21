//
//  OC_AES_Network_ReverseUITestsLaunchTests.m
//  OC-AES-Network-ReverseUITests
//
//  Created by 程 on 2026/2/21.
//

#import <XCTest/XCTest.h>

@interface OC_AES_Network_ReverseUITestsLaunchTests : XCTestCase

@end

@implementation OC_AES_Network_ReverseUITestsLaunchTests

+ (BOOL)runsForEachTargetApplicationUIConfiguration {
    return YES;
}

- (void)setUp {
    self.continueAfterFailure = NO;
}

- (void)testLaunch {
    XCUIApplication *app = [[XCUIApplication alloc] init];
    [app launch];

    // Insert steps here to perform after app launch but before taking a screenshot,
    // such as logging into a test account or navigating somewhere in the app

    XCTAttachment *attachment = [XCTAttachment attachmentWithScreenshot:XCUIScreen.mainScreen.screenshot];
    attachment.name = @"Launch Screen";
    attachment.lifetime = XCTAttachmentLifetimeKeepAlways;
    [self addAttachment:attachment];
}

@end
