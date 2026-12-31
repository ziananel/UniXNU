// SPDX-License-Identifier: BSD-2-Clause-Patent
//
// org.unixnu.sep-verifier — root-only userspace helper for UniXNU sheng (SM8550).
//
// Reads the OpenDirectory local-user ShadowHashData (SALTED-SHA512-PBKDF2) from
// /var/db/dslocal, packs a MinimalSepPbkdf2VerifierReq, and pushes it to the
// MinimalAppleSEP UserClient (sel=7) so keybag 3 (session) is enrolled.
// Polls the user plist and re-pushes on password change (live rotation).
//
// This is a skeleton for the fork build. ABI layout/selectors/return codes
// come from MinimalAppleSEPAbi.h (shared with the in-kernel driver).
//
// Pending on-device verification (see OD-SEP-VERIFIER-PUSHER.md §5.2):
//   - real dslocal record may be normalized to 64B hash / alternate key name;
//   - SEP service readiness race (waitForMatchingService + retry backoff).

#import <Foundation/Foundation.h>
#import <IOKit/IOKitLib.h>

#include <stdint.h>
#include <string.h>
#include <unistd.h>

#include "MinimalAppleSEPAbi.h"

// Poll interval (seconds): retry until the SEP node is up, then watch rotation.
enum { kPollSec = 5 };

// ---------------------------------------------------------------------------
// OD record parsing
// ---------------------------------------------------------------------------

static const char *kDslocalUsersDir = "/var/db/dslocal/nodes/Default/users";

// Decode the nested BINARY plist carried in a ShadowHashData array element.
static NSDictionary *decodeShadowDict(NSData *shadowData) {
    if (!shadowData) return nil;
    id inner = [NSPropertyListSerialization propertyListWithData:shadowData
                                                          options:NSPropertyListImmutable
                                                           format:NULL
                                                            error:NULL];
    if (![inner isKindOfClass:[NSDictionary class]]) return nil;
    return (NSDictionary *)inner;
}

// Pull SALTED-SHA512-PBKDF2 fields out of a user record.
// Returns: dict { @"salt": NSData, @"iterations": NSNumber, @"hash": NSData(<=64B) }
static NSDictionary *readPbkdf2FromRecord(NSDictionary *record) {
    id shadowList = record[@"ShadowHashData"];
    if (![shadowList isKindOfClass:[NSArray class]] || [shadowList count] == 0) return nil;

    for (id elem in (NSArray *)shadowList) {
        NSData *shadow = nil;
        if ([elem isKindOfClass:[NSData class]]) {
            shadow = (NSData *)elem;
        } else if ([elem isKindOfClass:[NSString class]]) {
            shadow = [[NSData alloc] initWithBase64EncodedString:(NSString *)elem options:0];
        }
        NSDictionary *dict = decodeShadowDict(shadow);
        if (!dict) continue;

        id pbkdf2 = dict[@"SALTED-SHA512-PBKDF2"];
        if (![pbkdf2 isKindOfClass:[NSDictionary class]]) continue;
        NSDictionary *p = (NSDictionary *)pbkdf2;

        // UniXNU seed writes key `entropy` (128B); standard OD may name it `Hashes`.
        NSData *entropy = p[@"entropy"] ?: p[@"Hashes"];
        NSData *salt = p[@"salt"];
        NSNumber *iters = p[@"iterations"];
        if (!entropy || !salt || !iters) continue;

        // MinimalSEP evaluates RFC T1 (first 64B SHA512). Use first 64B; 64B passes through.
        const NSUInteger hashLen = MIN((NSUInteger)MINIMAL_SEP_PBKDF2_HASH_LEN, entropy.length);
        NSData *hash = [entropy subdataWithRange:NSMakeRange(0, hashLen)];
        return @{ @"salt": salt, @"iterations": iters, @"hash": hash };
    }
    return nil;
}

static NSDictionary *readUserRecord(const char *user) {
    NSString *path = [NSString stringWithFormat:@"%s/%s.plist", kDslocalUsersDir, user];
    NSData *data = [NSData dataWithContentsOfFile:path];
    if (!data) return nil;
    id rec = [NSPropertyListSerialization propertyListWithData:data
                                                       options:NSPropertyListImmutable
                                                        format:NULL
                                                         error:NULL];
    return [rec isKindOfClass:[NSDictionary class]] ? (NSDictionary *)rec : nil;
}

// Resolve the first non-system local user (uid >= 501). Current sheng: single seed user.
static NSString *firstLocalUser(void) {
    NSFileManager *fm = [NSFileManager defaultManager];
    NSError *err = nil;
    NSArray *files = [fm contentsOfDirectoryAtPath:[NSString stringWithUTF8String:kDslocalUsersDir] error:&err];
    for (NSString *f in files) {
        if (![f hasSuffix:@".plist"]) continue;
        NSString *name = [f stringByDeletingPathExtension];
        NSDictionary *rec = readUserRecord(name.UTF8String);
        if (!rec) continue;
        NSArray *uidArr = rec[@"uid"];
        if (uidArr.count == 0) continue;
        NSInteger uid = [uidArr[0] integerValue];
        if (uid >= 501) return name;
    }
    return nil;
}

// ---------------------------------------------------------------------------
// SEP UserClient
// ---------------------------------------------------------------------------

static io_connect_t openSepService(io_service_t *outService) {
    io_service_t service = IOServiceGetMatchingService(kIOMainPortDefault,
                                                       IOServiceMatching("MinimalAppleSEP"));
    if (!service) return 0;
    io_connect_t connect = 0;
    kern_return_t kr = IOServiceOpen(service, mach_task_self(), 0, &connect);
    if (kr != KERN_SUCCESS) { IOObjectRelease(service); return 0; }
    *outService = service;
    return connect;
}

static int pushVerifier(io_connect_t connect, NSDictionary *pbkdf2) {
    MinimalSepPbkdf2VerifierReq req;
    memset(&req, 0, sizeof(req));

    req.handle = kMinimalSepKeybagSession;          // keybag 3
    req.iterations = (uint32_t)MAX((NSUInteger)MINIMAL_SEP_PBKDF2_MIN_ITER,
                      MIN((NSUInteger)MINIMAL_SEP_PBKDF2_MAX_ITER,
                          [pbkdf2[@"iterations"] unsignedIntValue]));
    req.saltLen = (uint32_t)MIN((NSUInteger)MINIMAL_SEP_PBKDF2_SALT_LEN, [pbkdf2[@"salt"] length]);
    req.hashLen = (uint32_t)MIN((NSUInteger)MINIMAL_SEP_PBKDF2_HASH_LEN, [pbkdf2[@"hash"] length]);

    memcpy(req.salt, [pbkdf2[@"salt"] bytes], req.saltLen);
    memcpy(req.expectedHash, [pbkdf2[@"hash"] bytes], req.hashLen);

    kern_return_t kr = IOConnectCallExternalMethod(
        connect, kMinimalSepSelSetPbkdf2Verifier,
        NULL, 0,
        &req, sizeof(req),
        NULL, NULL);
    return (kr == KERN_SUCCESS) ? kMinimalSepStatusSuccess : kMinimalSepStatusUnsupported;
}

static int readState(io_connect_t connect, MinimalSepKeybagState *outState) {
    uint64_t scalarIn = (uint64_t)(int64_t)kMinimalSepKeybagSession;
    memset(outState, 0, sizeof(*outState));
    size_t outSize = sizeof(*outState);
    kern_return_t kr = IOConnectCallExternalMethod(
        connect, kMinimalSepSelGetKeybagState,
        &scalarIn, 1,
        NULL, 0,
        outState, &outSize);
    return (kr == KERN_SUCCESS) ? kMinimalSepStatusSuccess : kMinimalSepStatusUnsupported;
}

// ---------------------------------------------------------------------------
// Main
// ---------------------------------------------------------------------------

int main(int argc, const char *argv[]) {
    @autoreleasepool {
        NSString *user = firstLocalUser();
        if (!user) {
            fprintf(stderr, "sep-verifier: no local user found\n");
            return 1;
        }

        NSData *lastHash = nil;
        for (;;) {
            io_service_t service = 0;
            io_connect_t connect = openSepService(&service);

            if (connect) {
                NSDictionary *rec = readUserRecord(user.UTF8String);
                NSDictionary *pbkdf2 = readPbkdf2FromRecord(rec);
                if (pbkdf2) {
                    // Content signature gates re-push (live rotation).
                    NSData *sig = [NSKeyedArchiver archivedDataWithRootObject:pbkdf2 requiringSecureCoding:NO error:NULL];
                    BOOL changed = !lastHash || ![sig isEqualToData:lastHash];
                    if (changed) {
                        int rc = pushVerifier(connect, pbkdf2);
                        MinimalSepKeybagState st;
                        if (readState(connect, &st) == kMinimalSepStatusSuccess) {
                            fprintf(stderr, "sep-verifier: sel=7 rc=%d configured=%u unlocked=%u fails=%u backoff=%u\n",
                                    rc, st.configured, st.unlocked, st.failedCount, st.backoffSec);
                        }
                        if (rc == kMinimalSepStatusSuccess) lastHash = sig;
                    }
                }
                IOServiceClose(connect);
                IOObjectRelease(service);
            }

            // Retry backoff until the SEP node is up; then poll for rotation.
            sleep(kPollSec);
        }
    }
    return 0;
}
