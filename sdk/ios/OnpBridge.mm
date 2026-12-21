#import "OnpBridge.h"
#include "../include/onp/onp.hpp"

#include <vector>
#include <string>

@interface OnpClient () <NSURLSessionWebSocketDelegate>

@property (nonatomic, strong) NSURLSession *session;
@property (nonatomic, strong) NSURLSessionWebSocketTask *webSocketTask;
@property (nonatomic, copy) OnpConnectCompletion connectCompletion;
@property (nonatomic, copy) OnpMessageCallback messageCallback;
@property (nonatomic, assign) BOOL isConnected;
@property (nonatomic, assign) BOOL isAuthenticated;

@end

@implementation OnpClient {
    onp::Session _onpSession;
}

+ (instancetype)sharedClient {
    static OnpClient *instance = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        instance = [[OnpClient alloc] init];
    });
    return instance;
}

- (instancetype)init {
    self = [super init];
    if (self) {
        _isConnected = NO;
        _isAuthenticated = NO;
    }
    return self;
}

- (void)connectToURL:(NSURL *)gatewayURL completion:(OnpConnectCompletion)completion {
    [self disconnect];

    self.connectCompletion = completion;
    _onpSession.Reset();

    NSURLSessionConfiguration *config = [NSURLSessionConfiguration defaultSessionConfiguration];
    self.session = [NSURLSession sessionWithConfiguration:config delegate:self delegateQueue:[NSOperationQueue mainQueue]];
    self.webSocketTask = [self.session webSocketTaskWithURL:gatewayURL];

    [self.webSocketTask resume];
    self.isConnected = YES;

    // Start listening immediately
    [self listenForFrames];

    // Create and transmit Handshake SYN frame (ClientHello)
    try {
        std::vector<uint8_t> syn = _onpSession.CreateHandshakeSyn();
        NSData *synData = [NSData dataWithBytes:syn.data() length:syn.size()];
        NSURLSessionWebSocketMessage *msg = [[NSURLSessionWebSocketMessage alloc] initWithData:synData];

        [self.webSocketTask sendMessage:msg completionHandler:^(NSError * _Nullable error) {
            if (error) {
                if (self.connectCompletion) {
                    self.connectCompletion(NO, error.localizedDescription);
                    self.connectCompletion = nil;
                }
            }
        }];
    } catch (const std::exception &ex) {
        if (self.connectCompletion) {
            self.connectCompletion(NO, [NSString stringWithUTF8String:ex.what()]);
            self.connectCompletion = nil;
        }
    }
}

- (void)listenForFrames {
    if (!self.isConnected || !self.webSocketTask) return;

    __weak typeof(self) weakSelf = self;
    [self.webSocketTask receiveMessageWithCompletionHandler:^(NSURLSessionWebSocketMessage * _Nullable message, NSError * _Nullable error) {
        __strong typeof(weakSelf) strongSelf = weakSelf;
        if (!strongSelf) return;

        if (error) {
            [strongSelf handleDisconnectError:error];
            return;
        }

        if (message.type == NSURLSessionWebSocketMessageTypeData && message.data) {
            [strongSelf processRawFrame:message.data];
        }

        [strongSelf listenForFrames];
    }];
}

- (void)processRawFrame:(NSData *)frameData {
    const uint8_t *bytes = (const uint8_t *)frameData.bytes;
    size_t len = frameData.length;

    if (len < 8) return;

    // Check if Handshake ACK (Flags & 0x02)
    if (!_onpSession.IsEstablished() && (bytes[3] & 0x02)) {
        std::string err;
        if (_onpSession.ProcessHandshakeAck(bytes, len, err)) {
            self.isAuthenticated = YES;
            if (self.connectCompletion) {
                self.connectCompletion(YES, nil);
                self.connectCompletion = nil;
            }
        } else {
            if (self.connectCompletion) {
                self.connectCompletion(NO, [NSString stringWithUTF8String:err.c_str()]);
                self.connectCompletion = nil;
            }
        }
        return;
    }

    // Process Encrypted Frame
    if (_onpSession.IsEstablished() && (bytes[3] & 0x08)) {
        uint16_t opcode = 0;
        std::vector<uint8_t> payload;
        std::string err;

        if (_onpSession.Decrypt(bytes, len, opcode, payload, err)) {
            if (self.messageCallback) {
                NSData *payloadData = [NSData dataWithBytes:payload.data() length:payload.size()];
                self.messageCallback(opcode, payloadData);
            }
        }
    }
}

- (void)sendOpcode:(uint16_t)logicalOpcode payload:(NSData *)payload completion:(nullable void (^)(NSError * _Nullable error))completion {
    if (!_onpSession.IsEstablished() || !self.webSocketTask) {
        if (completion) {
            completion([NSError errorWithDomain:@"ONP" code:-1 userInfo:@{NSLocalizedDescriptionKey: @"Session not established"}]);
        }
        return;
    }

    try {
        const uint8_t *pData = payload ? (const uint8_t *)payload.bytes : nullptr;
        size_t pLen = payload ? payload.length : 0;

        std::vector<uint8_t> encFrame = _onpSession.Encrypt(logicalOpcode, pData, pLen);
        NSData *frameData = [NSData dataWithBytes:encFrame.data() length:encFrame.size()];
        NSURLSessionWebSocketMessage *msg = [[NSURLSessionWebSocketMessage alloc] initWithData:frameData];

        [self.webSocketTask sendMessage:msg completionHandler:completion];
    } catch (const std::exception &ex) {
        if (completion) {
            completion([NSError errorWithDomain:@"ONP" code:-2 userInfo:@{NSLocalizedDescriptionKey: [NSString stringWithUTF8String:ex.what()]}]);
        }
    }
}

- (void)onMessageReceived:(OnpMessageCallback)callback {
    self.messageCallback = callback;
}

- (void)disconnect {
    self.isConnected = NO;
    self.isAuthenticated = NO;
    if (self.webSocketTask) {
        [self.webSocketTask cancelWithCloseCode:NSURLSessionWebSocketCloseCodeNormalClosure reason:nil];
        self.webSocketTask = nil;
    }
    if (self.session) {
        [self.session invalidateAndCancel];
        self.session = nil;
    }
    _onpSession.Reset();
}

- (void)handleDisconnectError:(NSError *)error {
    [self disconnect];
    if (self.connectCompletion) {
        self.connectCompletion(NO, error.localizedDescription);
        self.connectCompletion = nil;
    }
}

@end
