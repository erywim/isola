#import <Foundation/Foundation.h>
#import <UserNotifications/UserNotifications.h>
#include <stdatomic.h>
#include <stdio.h>

typedef void (*IsolaNotificationActionCallback)(const char *action_id, const char *payload_json);

static _Atomic(IsolaNotificationActionCallback) gActionCallback = NULL;

static NSString *const kIsolaClashAlertCategory = @"ISOLA_CLASH_ALERT";
static NSString *const kIsolaSwitchClashAction = @"ISOLA_SWITCH_CLASH_NODE";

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

static void isola_register_categories(UNUserNotificationCenter *center) API_AVAILABLE(macos(10.14)) {
    UNNotificationAction *switchAction =
        [UNNotificationAction actionWithIdentifier:kIsolaSwitchClashAction
                                             title:@"一键更换节点"
                                           options:UNNotificationActionOptionNone];
    UNNotificationCategory *clashCategory =
        [UNNotificationCategory categoryWithIdentifier:kIsolaClashAlertCategory
                                               actions:@[switchAction]
                                     intentIdentifiers:@[]
                                               options:UNNotificationCategoryOptionNone];
    [center setNotificationCategories:[NSSet setWithObject:clashCategory]];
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
        NSString *actionId = response.actionIdentifier ?: @"";
        if (![actionId isEqualToString:UNNotificationDismissActionIdentifier]) {
            NSDictionary *info = response.notification.request.content.userInfo;
            id rawPayload = info[@"isolaPayload"];
            const char *utf8Payload = "{}";
            if ([rawPayload isKindOfClass:[NSString class]]) {
                const char *s = [(NSString *)rawPayload UTF8String];
                if (s && s[0] != '\0') {
                    utf8Payload = s;
                }
            }
            const char *utf8Action = actionId.UTF8String ?: "";
            IsolaNotificationActionCallback cb = atomic_load(&gActionCallback);
            if (cb) {
                cb(utf8Action, utf8Payload);
            }
        }
    }
    completionHandler();
}

@end

API_AVAILABLE(macos(10.14))
static IsolaUNDelegate *gDelegate = nil;

static int isola_map_settings_status(UNNotificationSettings *settings) API_AVAILABLE(macos(10.14)) {
    if (!settings) {
        return -1;
    }
    switch (settings.authorizationStatus) {
        case UNAuthorizationStatusNotDetermined:
            return 1;
        case UNAuthorizationStatusDenied:
            return 2;
        case UNAuthorizationStatusAuthorized:
            if (settings.alertSetting == UNNotificationSettingDisabled) {
                return 2;
            }
            return 3;
        case UNAuthorizationStatusProvisional:
            return 4;
        default:
            return -1;
    }
}

int isola_macos_notifications_init(IsolaNotificationActionCallback callback) {
    atomic_store(&gActionCallback, callback);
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
                isola_register_categories(center);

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

/// Synchronously query macOS notification authorization status (MUST be called off the main thread).
/// Return codes: 0=not_app_bundle, 1=not_determined, 2=denied, 3=authorized, 4=provisional, -1=unknown.
int isola_macos_notifications_auth_status(void) {
    @autoreleasepool {
        if (!isola_is_valid_app_bundle()) {
            return 0;
        }
        if (@available(macOS 10.14, *)) {
            @try {
                UNUserNotificationCenter *center = [UNUserNotificationCenter currentNotificationCenter];
                dispatch_semaphore_t sem = dispatch_semaphore_create(0);
                __block int result = -1;
                [center getNotificationSettingsWithCompletionHandler:^(UNNotificationSettings *settings) {
                    result = isola_map_settings_status(settings);
                    dispatch_semaphore_signal(sem);
                }];
                dispatch_time_t timeout = dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2 * NSEC_PER_SEC));
                if (dispatch_semaphore_wait(sem, timeout) != 0) {
                    return -1;
                }
                return result;
            } @catch (NSException *ex) {
                fprintf(stderr, "[Isola] 查询通知权限异常: %s (%s)\n",
                        ex.name.UTF8String, ex.reason.UTF8String);
                return -1;
            }
        }
        return 0;
    }
}

/// Trigger macOS notification authorization dialog if not determined, then return updated status code.
/// MUST be called off the main thread.
int isola_macos_notifications_request_auth(void) {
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
                isola_register_categories(center);

                int current = isola_macos_notifications_auth_status();
                if (current != 1) {
                    return current;
                }

                dispatch_semaphore_t sem = dispatch_semaphore_create(0);
                UNAuthorizationOptions opts =
                    UNAuthorizationOptionAlert | UNAuthorizationOptionSound | UNAuthorizationOptionBadge;
                [center requestAuthorizationWithOptions:opts completionHandler:^(BOOL granted, NSError *err) {
                    (void)granted;
                    if (err) {
                        fprintf(stderr, "[Isola] 请求 macOS 通知授权失败: %s\n",
                                err.localizedDescription.UTF8String);
                    }
                    dispatch_semaphore_signal(sem);
                }];
                dispatch_time_t timeout = dispatch_time(DISPATCH_TIME_NOW, (int64_t)(3 * NSEC_PER_SEC));
                (void)dispatch_semaphore_wait(sem, timeout);
                return isola_macos_notifications_auth_status();
            } @catch (NSException *ex) {
                fprintf(stderr, "[Isola] 请求通知权限异常: %s (%s)\n",
                        ex.name.UTF8String, ex.reason.UTF8String);
                return -1;
            }
        }
        return 0;
    }
}

static BOOL isola_is_auth_deliverable(UNAuthorizationStatus status) API_AVAILABLE(macos(10.14)) {
    return (status == UNAuthorizationStatusAuthorized || status == UNAuthorizationStatusProvisional);
}

static UNNotificationRequest *isola_build_request(
    const char *identifier,
    const char *title,
    const char *subtitle,
    const char *body,
    const char *payload_json,
    const char *category_id,
    int urgent
) API_AVAILABLE(macos(10.14)) {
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
    NSString *catStr = (category_id && category_id[0] != '\0')
        ? [NSString stringWithUTF8String:category_id]
        : nil;

    UNMutableNotificationContent *content = [[UNMutableNotificationContent alloc] init];
    content.title = titleStr ?: @"Isola";
    if (subtitleStr && subtitleStr.length > 0) {
        content.subtitle = subtitleStr;
    }
    content.body = bodyStr ?: @"";
    content.threadIdentifier = @"isola-proxy-health";
    content.sound = urgent ? [UNNotificationSound defaultSound] : nil;
    if (catStr && catStr.length > 0) {
        content.categoryIdentifier = catStr;
    }
    if (@available(macOS 12.0, *)) {
        content.interruptionLevel = UNNotificationInterruptionLevelActive;
    }
    if (payloadStr && payloadStr.length > 0) {
        content.userInfo = @{ @"isolaPayload": payloadStr };
    }

    return [UNNotificationRequest requestWithIdentifier:reqId content:content trigger:nil];
}

int isola_macos_notifications_post(
    const char *identifier,
    const char *title,
    const char *subtitle,
    const char *body,
    const char *payload_json,
    const char *category_id,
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
                isola_register_categories(center);

                UNNotificationRequest *request = isola_build_request(
                    identifier, title, subtitle, body, payload_json, category_id, urgent);

                [center getNotificationSettingsWithCompletionHandler:^(UNNotificationSettings *settings) {
                    if (isola_is_auth_deliverable(settings.authorizationStatus) &&
                        settings.alertSetting != UNNotificationSettingDisabled) {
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

/// Synchronously post a notification and report exact delivery result (for test button; off main thread).
/// Return codes: 1=delivered, 0=not_app_bundle, -2=denied, -3=add_error, -1=timeout/exception.
int isola_macos_notifications_post_sync(
    const char *identifier,
    const char *title,
    const char *subtitle,
    const char *body,
    const char *payload_json,
    const char *category_id,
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
                isola_register_categories(center);

                int status = isola_macos_notifications_request_auth();
                if (status != 3 && status != 4) {
                    return (status == 2 || status == 1) ? -2 : status;
                }

                UNNotificationRequest *request = isola_build_request(
                    identifier, title, subtitle, body, payload_json, category_id, urgent);
                dispatch_semaphore_t sem = dispatch_semaphore_create(0);
                __block int delivery = -1;
                [center addNotificationRequest:request withCompletionHandler:^(NSError *err) {
                    if (err) {
                        fprintf(stderr, "[Isola] 发送测试通知失败: %s\n",
                                err.localizedDescription.UTF8String);
                        delivery = -3;
                    } else {
                        delivery = 1;
                    }
                    dispatch_semaphore_signal(sem);
                }];
                dispatch_time_t timeout = dispatch_time(DISPATCH_TIME_NOW, (int64_t)(3 * NSEC_PER_SEC));
                if (dispatch_semaphore_wait(sem, timeout) != 0) {
                    return -1;
                }
                return delivery;
            } @catch (NSException *ex) {
                fprintf(stderr, "[Isola] 发送测试通知异常: %s (%s)\n",
                        ex.name.UTF8String, ex.reason.UTF8String);
                return -1;
            }
        }
        return 0;
    }
}
