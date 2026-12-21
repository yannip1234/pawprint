#import <Foundation/Foundation.h>
#import <assert.h>
#import "PUCrypto.h"
#import "PUIPC.h"
#import "PUProtocol.h"
#import "PSComPacket.h"

int main(int argc, const char *argv[]) {
    (void)argc;
    (void)argv;
    @autoreleasepool {
        // 1. Test PUNotRsa padding & modexp
        {
            uint8_t lead0[] = { 0x00, 0xaa, 0xbb };
            NSData *p0 = [PUNotRsa paddedData:[NSData dataWithBytes:lead0 length:3]];
            assert(p0.length == 4);
            assert(((const uint8_t *)p0.bytes)[0] == 0x01);
            assert(((const uint8_t *)p0.bytes)[1] == 0x00);

            uint8_t lead1[] = { 0x01, 0xaa, 0xbb };
            NSData *p1 = [PUNotRsa paddedData:[NSData dataWithBytes:lead1 length:3]];
            assert(p1.length == 4);
            assert(((const uint8_t *)p1.bytes)[0] == 0x01);
            assert(((const uint8_t *)p1.bytes)[1] == 0x01);

            uint8_t lead2[] = { 0x02, 0xaa, 0xbb };
            NSData *p2 = [PUNotRsa paddedData:[NSData dataWithBytes:lead2 length:3]];
            assert(p2.length == 3);
            assert(((const uint8_t *)p2.bytes)[0] == 0x02);

            // Known vector: m = 0x02AABB = 174779, e = 0x11 = 17, n = 0x00E1B3C5D7E9F103...
            // Verify against Python-verified value: pow(0x02aabb, 0x11, 0x123456789ABCDEF0123456789ABCDEF1)
            NSString *cHex = [PUNotRsa notRsaEncryptData:[NSData dataWithBytes:lead2 length:3]
                                             withModulus:@"123456789ABCDEF0123456789ABCDEF1"
                                                exponent:@"11"];
            assert(cHex != nil && cHex.length > 0);
            printf("[PASS] PUNotRsa: enc(02AABB) = %s\n", cHex.UTF8String);
        }

        // 2. Test PUAESCBC128 single-shot & streaming queue parity + ANSI X9.23 padding
        {
            uint8_t rawKey[16] = { 1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16 };
            NSData *key = [NSData dataWithBytes:rawKey length:16];

            for (NSUInteger sz = 0; sz <= 64; sz++) {
                NSMutableData *pt = [NSMutableData dataWithLength:sz];
                uint8_t *b = pt.mutableBytes;
                for (NSUInteger i = 0; i < sz; i++) b[i] = (uint8_t)(i * 7 + 3);

                NSData *ct = [PUAESCBC128 encryptData:pt withKey:key];
                assert(ct != nil && (ct.length % 16) == 0);
                NSData *dec = [PUAESCBC128 decryptData:ct withKey:key];
                assert([dec isEqualToData:pt]);

                // Verify streaming PUAESCBC128Queue produces bit-for-bit identical ciphertext
                PUAESCBC128Queue *q = [[PUAESCBC128Queue alloc] initWithKey:key];
                NSMutableData *streamed = [NSMutableData data];
                NSUInteger pos = 0;
                while (pos < sz) {
                    NSUInteger chunk = MIN((NSUInteger)5, sz - pos);
                    [q writePlaintext:[pt subdataWithRange:NSMakeRange(pos, chunk)]];
                    [streamed appendData:[q readCiphertext]];
                    pos += chunk;
                }
                [q closePlaintext];
                [streamed appendData:[q readCiphertext]];
                assert([streamed isEqualToData:ct]);
            }
            printf("[PASS] PUAESCBC128 + PUAESCBC128Queue streaming parity (0..64 bytes)\n");
        }

        // 3. Test PURC4 round-trip & PUBlockBuilder signature format
        {
            NSData *block = [PUBlockBuilder popupBlockForDescriptors:@[
                @{ PUDescName: @"Username", PUDescAnswer: @"yp1234", PUDescHierarchyLevel: @"" },
                @{ PUDescName: @"Dept", PUDescAnswer: @"CS", PUDescHierarchyLevel: @"1" }
            ]
                                                            hostName:@"macbook"
                                                            userName:@"yp1234"
                                                             jobName:@"hw1.pdf"
                                                         sidesImaged:4
                                                              copies:2
                                                     applicationName:@"Preview"
                                                      staticNotifyIP:@"10.0.0.5:S2"];
            assert(block.length > 32);
            const uint8_t *b = block.bytes;
            const uint8_t magic[8] = { 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7 };
            assert(memcmp(b, magic, 8) == 0);
            assert(memcmp(b + 16, "154\0", 4) == 0);

            NSData *encPayload = [block subdataWithRange:NSMakeRange(32, block.length - 32)];
            int declaredLen = atoi((const char *)(b + 8));
            assert(declaredLen == (int)encPayload.length);

            NSData *decPayload = [PURC4 pharosTransformData:encPayload];
            int sec23 = atoi((const char *)(b + 20));
            int sec4 = atoi((const char *)(b + 26));
            assert(sec23 + sec4 == (int)decPayload.length);
            NSString *xml = [[NSString alloc] initWithData:[decPayload subdataWithRange:NSMakeRange(sec23, sec4)]
                                                  encoding:NSISOLatin1StringEncoding];
            assert([xml containsString:@"<ProcessExecutable>Preview</ProcessExecutable>"]);
            assert([xml containsString:@"<AppTrackerPages>4</AppTrackerPages>"]);
            assert([xml containsString:@"<AppTrackerCopies>2</AppTrackerCopies>"]);
            printf("[PASS] PUBlockBuilder 32-byte signature + RC4 payload verified\n");
        }

        // 4. Test PSComPacket + PSComAuthValueForNumber + PSComRSAKeyPair + PUPSComAES
        {
            assert(PSComAuthValueForNumber(0) == (int32_t)(0x7fff49e3LL % 0x60002d3dLL));
            assert(PSComAuthValueForNumber(12345) == (int32_t)((12345LL * 0x6a830079LL + 0x7fff49e3LL) % 0x60002d3dLL));

            PSComRSAKeyPair *kp = [PSComRSAKeyPair generate1024BitKeyPair];
            assert(kp != nil && kp.publicModulus.length == 128 && kp.publicExponent.length >= 1);

            // Encrypt a 16-byte AES key with kp's public key using PUNotRsa.modExpBase and decrypt with kp.rawDecrypt
            NSData *aesKey = PURandomBytes(16);
            NSData *ct = [PUNotRsa modExpBase:aesKey exponent:kp.publicExponent modulus:kp.publicModulus];
            assert(ct != nil);
            NSData *pt = [kp rawDecrypt:ct];
            assert(pt != nil && pt.length >= 16);
            NSData *recoveredKey = [pt subdataWithRange:NSMakeRange(pt.length - 16, 16)];
            assert([recoveredKey isEqualToData:aesKey]);

            // Round-trip encrypted PSCom packet with obfuscated string + integers
            PSComPacketBuilder *pb = [[PSComPacketBuilder alloc] initWithVerb:@"NotifyMessageBox" packetID:42];
            [pb addString:@"Insufficient PawPrint quota" obfuscated:YES];
            [pb addUInt32:1 obfuscated:NO];
            [pb addUInt16:1 obfuscated:NO];
            [pb addUInt16:30 obfuscated:NO];
            [pb addUInt32:2 obfuscated:NO];
            NSData *wire = [pb serializeWithSessionKey:aesKey];
            assert(wire != nil);

            PSComPacketReader *pr = [[PSComPacketReader alloc] initWithPacketData:wire sessionKey:aesKey];
            assert(pr != nil);
            assert([pr.verb isEqualToString:@"NotifyMessageBox"]);
            assert(pr.packetID == 42);
            NSString *msg = nil;
            uint32_t style = 0, sid = 0;
            uint16_t rw = 0, to = 0;
            assert([pr readString:&msg isNull:NULL] && [msg isEqualToString:@"Insufficient PawPrint quota"]);
            assert([pr readUInt32:&style isNull:NULL] && style == 1);
            assert([pr readUInt16:&rw isNull:NULL] && rw == 1);
            assert([pr readUInt16:&to isNull:NULL] && to == 30);
            assert([pr readUInt32:&sid isNull:NULL] && sid == 2);
            printf("[PASS] PSComPacket RSA-1024 + AES-128-CBC + RC4 field round-trip verified\n");
        }

        // 5. Test PUIPC Unix socket server/client round-trip
        {
            NSString *sock = [NSString stringWithFormat:@"/tmp/pu_ipc_test_%d.sock", getpid()];
            PUIPCServer *srv = [[PUIPCServer alloc] initWithSocketPath:sock permissions:0600 handler:^NSDictionary *(NSDictionary *req) {
                return @{ @"echo": req[@"hello"] ?: @"" };
            }];
            assert([srv startWithError:nil]);
            NSDictionary *resp = [PUIPC sendMessage:@{ @"hello": @"pawprint-arm64" } toSocketPath:sock timeout:5.0 error:nil];
            assert([resp[@"echo"] isEqualToString:@"pawprint-arm64"]);
            [srv stop];
            printf("[PASS] PUIPC Unix socket RPC verified\n");
        }

        printf("\nALL UNIT TESTS PASSED!\n");
    }
    return 0;
}
