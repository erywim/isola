#import <Foundation/Foundation.h>
#import <UserNotifications/UserNotifications.h>
#include <stdatomic.h>
#include <stdio.h>

typedef void (*IsolaNotificationClickCallback)(const char *payload_json);

static _Atomic(IsolaNotificationClickCallback) gClickCallback = NULL;

static BOOL isola_is_valid_app_bundle(void) {
    NSBundle *bundle = [NSBundle mainBundle];
    if (!bundle) {
        return NO;
    }
    NSString *bid = bundle.bundleIdentifier;
    if (!bid || bid.length == 0) {
        return NO;
    }
    NSString *ext = bundle.bundleURL.pathExtension;
    if (!ext || [ext caseInsensitiveCompare:@"app"] != NSOrderedSame) {
        return NO;
    }
    return YES;
}

API_AVAILABLE(macos(10.14))
@interface IsolaUNDelegate : NSObject <UNUserNotificationCenterDelegate>
@end

@implementation IsolaUNDelegate

- (void)userNotificationCenter:(UNUserNotificationCenter *)center
       willPresentNotification:(UNNotification *)notification
         withCompletionHandler:(void (^)(UNNotificationPresentationOptions options))completionHandler {
    (void)center;
    UNNotificationPresentationOptions opts = UNNotificationPresentationOptionNone;
    if (notification.request.content.sound != nil) {
        opts |= UNNotificationPresentationOptionSound;
    }
    if (@available(macOS 11.0, *)) {
        opts |= UNNotificationPresentationOptionBanner | UNNotificationPresentationOptionList;
    } else {
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
        opts |= UNNotificationPresentationOptionAlert;
#pragma clang diagnostic pop
    }
    completionHandler(opts);
}

- (void)userNotificationCenter:(UNUserNotificationCenter *)center
didReceiveNotificationResponse:(UNNotificationResponse *)response
         withCompletionHandler:(void (^)(void))completionHandler {
    (void)center;
    @autoreleasepool {
        NSString *actionId = response.actionIdentifier;
        if (![actionId isEqualToString:UNNotificationDismissActionIdentifier]) {
            NSDictionary *info = response.notification.request.content.userInfo;
            id rawPayload = info[@"isolaPayload"];
            const char *utf8 = "{}";
            if ([rawPayload isKindOfClass:[NSString class]]) {
                const char *s = [(NSString *)rawPayload UTF8String];
                if (s && s[0] != '\0') {
                    utf8 = s;
                }
            }
            IsolaNotificationClickCallback cb = atomic_load(&gClickCallback);
            if (cb) {
                cb(utf8);
            }
        }
    }
    completionHandler();
}

@end

API_AVAILABLE(macos(10.14))
static IsolaUNDelegate *gDelegate = nil;

int isola_macos_notifications_init(IsolaNotificationClickCallback callback) {
    atomic_store(&gClickCallback, callback);
    @autoreleasepool {
        if (!isola_is_valid_app_bundle()) {
            return 0;
        }
        if (@available(macOS 10.14, *)) {
            @try {
                UNUserNotificationCenter *center = [UNUserNotificationCenter currentNotificationCenter];
                static dispatch_once_t onceToken;
                dispatch_once(&onceToken, ^{
                    gDelegate = [[IsolaUNDelegate alloc] init];
                });
                center.delegate = gDelegate;

                [center getNotificationSettingsWithCompletionHandler:^(UNNotificationSettings *settings) {
                    if (settings.authorizationStatus == UNAuthorizationStatusNotDetermined) {
                        UNAuthorizationOptions opts =
                            UNAuthorizationOptionAlert | UNAuthorizationOptionSound | UNAuthorizationOptionBadge;
                        [center requestAuthorizationWithOptions:opts completionHandler:^(BOOL granted, NSError *err) {
                            if (err) {
                                fprintf(stderr, "[Isola] 请求 macOS 通知授权失败: %s\n",
                                        err.localizedDescription.UTF8String);
                            } else if (!granted) {
                                fprintf(stderr, "[Isola] macOS 系统通知未授权，可在 系统设置 → 通知 → Isola 中开启\n");
                            }
                        }];
                    }
                }];
                return 1;
            } @catch (NSException *ex) {
                fprintf(stderr, "[Isola] 初始化 UNUserNotificationCenter 异常: %s (%s)\n",
                        ex.name.UTF8String, ex.reason.UTF8String);
                return 0;
            }
        }
        return 0;
    }
}

static BOOL isola_is_auth_deliverable(UNAuthorizationStatus status) API_AVAILABLE(macos(10.14)) {
    if (status == UNAuthorizationStatusAuthorized || status == UNAuthorizationStatusProvisional) {
        return YES;
    }
    return NO;
}

int isola_macos_notifications_post(
    const char *identifier,
    const char *title,
    const char *subtitle,
    const char *body,
    const char *payload_json,
    int urgent
) {
    @autoreleasepool {
        if (!isola_is_valid_app_bundle()) {
            return 0;
        }
        if (@available(macOS 10.14, *)) {
            @try {
                UNUserNotificationCenter *center = [UNUserNotificationCenter currentNotificationCenter];
                if (gDelegate != nil && center.delegate == nil) {
                    center.delegate = gDelegate;
                }

                NSString *reqId = (identifier && identifier[0] != '\0')
                    ? [NSString stringWithUTF8String:identifier]
                    : [[NSUUID UUID] UUIDString];
                if (!reqId) {
                    reqId = [[NSUUID UUID] UUIDString];
                }

                NSString *titleStr = (title && title[0] != '\0')
                    ? [NSString stringWithUTF8String:title]
                    : @"Isola";
                NSString *subtitleStr = (subtitle && subtitle[0] != '\0')
                    ? [NSString stringWithUTF8String:subtitle]
                    : nil;
                NSString *bodyStr = (body && body[0] != '\0')
                    ? [NSString stringWithUTF8String:body]
                    : @"";
                NSString *payloadStr = (payload_json && payload_json[0] != '\0')
                    ? [NSString stringWithUTF8String:payload_json]
                    : nil;

                UNMutableNotificationContent *content = [[UNMutableNotificationContent alloc] init];
                content.title = titleStr ?: @"Isola";
                if (subtitleStr && subtitleStr.length > 0) {
                    content.subtitle = subtitleStr;
                }
                content.body = bodyStr ?: @"";
                content.threadIdentifier = @"isola-proxy-health";
                content.sound = urgent ? [UNNotificationSound defaultSound] : nil;
                if (@available(macOS 12.0, *)) {
                    content.interruptionLevel = UNNotificationInterruptionLevelActive;
                }
                if (payloadStr && payloadStr.length > 0) {
                    content.userInfo = @{ @"isolaPayload": payloadStr };
                }

                UNNotificationRequest *request = [UNNotificationRequest requestWithIdentifier:reqId
                                                                                      content:content
                                                                                      trigger:nil];

                [center getNotificationSettingsWithCompletionHandler:^(UNNotificationSettings *settings) {
                    if (isola_is_auth_deliverable(settings.authorizationStatus)) {
                        [center addNotificationRequest:request withCompletionHandler:^(NSError *err) {
                            if (err) {
                                fprintf(stderr, "[Isola] 发送系统通知失败: %s\n",
                                        err.localizedDescription.UTF8String);
                            }
                        }];
                    } else if (settings.authorizationStatus == UNAuthorizationStatusNotDetermined) {
                        UNAuthorizationOptions opts =
                            UNAuthorizationOptionAlert | UNAuthorizationOptionSound | UNAuthorizationOptionBadge;
                        [center requestAuthorizationWithOptions:opts completionHandler:^(BOOL granted, NSError *err) {
                            if (granted) {
                                [center addNotificationRequest:request withCompletionHandler:^(NSError *addErr) {
                                    if (addErr) {
                                        fprintf(stderr, "[Isola] 授权后发送系统通知失败: %s\n",
                                                addErr.localizedDescription.UTF8String);
                                    }
                                }];
                            } else if (err) {
                                fprintf(stderr, "[Isola] 请求 macOS 通知授权失败: %s\n",
                                        err.localizedDescription.UTF8String);
                            }
                        }];
                    } else {
                        fprintf(stderr, "[Isola] macOS 系统通知权限已关闭（status=%ld），请在 系统设置 → 通知 → Isola 中开启\n",
                                (long)settings.authorizationStatus);
                    }
                }];
                return 1;
            } @catch (NSException *ex) {
                fprintf(stderr, "[Isola] 发送 UNUserNotification 异常: %s (%s)\n",
                        ex.name.UTF8String, ex.reason.UTF8String);
                return 0;
            }
        }
        return 0;
    }
}
