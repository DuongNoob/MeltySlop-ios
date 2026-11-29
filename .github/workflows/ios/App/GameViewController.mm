#import "GameViewController.h"
#import "TouchOverlayView.h"

#import <GameController/GameController.h>
#import <Metal/Metal.h>
#import <QuartzCore/CAMetalLayer.h>

#include "mbaa_recomp/hle_input.h"
#include "mbaa_recomp/runtime_engine.h"

#include <arpa/inet.h>

#include <cerrno>
#include <cstdint>
#include <cstdlib>
#include <memory>
#include <string>

// NSUserDefaults keys for the CCCaster v3.1 Server Lobby form.
static NSString* const kLobbyDefaultsServer   = @"MBAACCLobbyServer";
static NSString* const kLobbyDefaultsName     = @"MBAACCLobbyName";
static NSString* const kLobbyDefaultsCode     = @"MBAACCLobbyCode";
static NSString* const kLobbyDefaultsDelay    = @"MBAACCLobbyDelay";
static NSString* const kLobbyDefaultsRollback = @"MBAACCLobbyRollback";

static const int kLobbyUiMaxDelay    = 10;  // UI cap; engine/protocol accept up to 254
static const int kLobbyUiMaxRollback = 15;  // CCCaster hook.dll cap (0x0f)
static const NSUInteger kLobbyMaxNameLength = 24;

static NSString* LobbyNSString(const std::string& s) {
    NSString* r = [NSString stringWithUTF8String:s.c_str()];
    return r ?: @"";
}

static bool LobbyParseInt(NSString* text, long lo, long hi, int* out) {
    const char* p = text.UTF8String;
    if (!p || *p == '\0') return false;
    errno = 0;
    char* end = nullptr;
    long v = std::strtol(p, &end, 10);
    if (errno != 0 || end == p || *end != '\0' || v < lo || v > hi) return false;
    *out = (int)v;
    return true;
}

static bool LobbyParseServerHostPort(NSString* text, std::string& outHost, uint16_t& outPort) {
    NSString* trimmed = [text stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    if (trimmed.length == 0) {
        outHost = mbaa_recomp::kCccasterDefaultLobbyHost;
        outPort = mbaa_recomp::kCccasterDefaultLobbyPort;
        return true;
    }
    NSArray<NSString*>* parts = [trimmed componentsSeparatedByString:@":"];
    if (parts.count == 1) {
        outHost = parts[0].UTF8String ? parts[0].UTF8String : "";
        outPort = mbaa_recomp::kCccasterDefaultLobbyPort;
        return !outHost.empty();
    }
    if (parts.count == 2) {
        int port = 0;
        if (!LobbyParseInt(parts[1], 1, 65535, &port)) return false;
        NSString* h = [parts[0] stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
        if (h.length == 0) return false;
        outHost = h.UTF8String ? h.UTF8String : "";
        outPort = (uint16_t)port;
        return !outHost.empty();
    }
    return false;
}

static NSString* LobbyStateName(const mbaa_recomp::LobbyStatus& st) {
    if (!st.state_label.empty()) return LobbyNSString(st.state_label);
    switch (st.state) {
        case mbaa_recomp::LobbyConnState::Disconnected: return @"Offline";
        case mbaa_recomp::LobbyConnState::Connecting:   return @"Connecting to lobby...";
        case mbaa_recomp::LobbyConnState::Connected:    return @"Connected";
        case mbaa_recomp::LobbyConnState::CreatingRoom: return @"Creating room...";
        case mbaa_recomp::LobbyConnState::JoiningRoom:  return @"Joining room...";
        case mbaa_recomp::LobbyConnState::InRoom:       return @"In Room";
        case mbaa_recomp::LobbyConnState::WaitingHost:  return @"Hosting in room";
        case mbaa_recomp::LobbyConnState::Challenging:  return @"Challenging...";
        case mbaa_recomp::LobbyConnState::InMatch:      return @"In Match";
        case mbaa_recomp::LobbyConnState::Error:        return @"Error";
    }
    return @"Offline";
}

@interface GameViewController () <TouchOverlayViewDelegate, UITextFieldDelegate, UIGestureRecognizerDelegate>

@property (nonatomic, strong) MTKView* metalView;
@property (nonatomic, strong) TouchOverlayView* touchOverlay;
@property (nonatomic, strong) UIView* onboardingView;
@property (nonatomic, strong) UILabel* onboardingStatusLabel;
@property (nonatomic, strong) UIView* pauseOverlayView;
@property (nonatomic, strong) UITextView* pauseDebugTextView;
@property (nonatomic, strong) UIButton* debugCopyButton;

// CCCaster v3.1 Server Lobby panel + HUD
@property (nonatomic, strong) UIView* lobbyPanelView;
@property (nonatomic, strong) UIScrollView* lobbyScrollView;
@property (nonatomic, strong) UITextField* lobbyServerField;
@property (nonatomic, strong) UITextField* lobbyNameField;
@property (nonatomic, strong) UITextField* lobbyDelayField;
@property (nonatomic, strong) UITextField* lobbyRollbackField;

@property (nonatomic, strong) UIStackView* lobbyEntrySection;
@property (nonatomic, strong) UITextField* lobbyCodeField;
@property (nonatomic, strong) UIButton* lobbyCreatePrivateButton;
@property (nonatomic, strong) UIButton* lobbyCreatePublicButton;
@property (nonatomic, strong) UIButton* lobbyJoinCodeButton;
@property (nonatomic, strong) UIButton* lobbyRefreshPublicButton;
@property (nonatomic, strong) UIStackView* lobbyPublicRoomsStack;

@property (nonatomic, strong) UIStackView* lobbyRoomSection;
@property (nonatomic, strong) UILabel* lobbyRoomCodeLabel;
@property (nonatomic, strong) UIButton* lobbyCopyCodeButton;
@property (nonatomic, strong) UIButton* lobbyHostMatchButton;
@property (nonatomic, strong) UIButton* lobbyLeaveRoomButton;
@property (nonatomic, strong) UIStackView* lobbyPlayersStack;

@property (nonatomic, strong) UITextView* lobbyStatusTextView;
@property (nonatomic, strong) UILabel* lobbyHudLabel;
@property (nonatomic, strong) NSTimer* lobbyRefreshTimer;

@property (nonatomic, assign) BOOL assetsReady;
@property (nonatomic, assign) BOOL engineStarted;
@property (nonatomic, assign) BOOL pausedBySystem;
@property (nonatomic, assign) BOOL pausedByUser;
@property (nonatomic, copy) NSString* resolvedAssetsDir;

@end

@implementation GameViewController {
    std::unique_ptr<mbaa_recomp::RuntimeEngine> _engine;
    NSString* _lobbyFormMessage;
    NSString* _lastPublicRoomsSignature;
    NSString* _lastPlayersSignature;
    NSMutableArray<NSString*>* _publicRoomCodes;
    NSMutableArray<NSDictionary<NSString*, NSString*>*>* _roomPlayerTargets;
}

#pragma mark - Lifecycle & iOS Hardware Policy (iPhone SE 2020)

- (void)viewDidLoad {
    [super viewDidLoad];
    self.view.backgroundColor = [UIColor blackColor];

    [self setupMetalView];
    [self setupTouchOverlay];
    [self setupPauseOverlay];
    [self setupLobbyUI];
    [self setupOnboardingView];

    [[NSNotificationCenter defaultCenter] addObserver:self
                                             selector:@selector(handleAppBecameActive:)
                                                 name:UIApplicationDidBecomeActiveNotification
                                               object:nil];

    [self checkBYOCAssetsAndBootIfReady];
}

- (void)dealloc {
    [[NSNotificationCenter defaultCenter] removeObserver:self];
    [_lobbyRefreshTimer invalidate];
    [self shutdownEngine];
}

- (BOOL)prefersStatusBarHidden {
    return YES;
}

- (BOOL)prefersHomeIndicatorAutoHidden {
    return YES;
}

- (UIRectEdge)preferredScreenEdgesDeferringSystemGestures {
    return UIRectEdgeAll;
}

- (UIInterfaceOrientationMask)supportedInterfaceOrientations {
    return UIInterfaceOrientationMaskLandscape;
}

- (void)didReceiveMemoryWarning {
    [super didReceiveMemoryWarning];
    // Critical on iPhone SE 2020 (3 GB RAM): evict LRU textures and trim transient caches.
    if (_engine && _engineStarted) {
        _engine->handle_memory_warning();
    }
}

- (void)viewDidLayoutSubviews {
    [super viewDidLayoutSubviews];
    [self updateViewportAndOverlayLayout];
}

- (void)setPausedBySystem:(BOOL)paused {
    _pausedBySystem = paused;
    self.metalView.paused = (paused || _pausedByUser || !_assetsReady);
}

- (void)shutdownEngine {
    [_lobbyRefreshTimer invalidate];
    _lobbyRefreshTimer = nil;
    if (_engine && _engineStarted) {
        _engine->lobby_disconnect();
        _engine->shutdown();
        _engineStarted = NO;
    }
    _engine.reset();
    _lobbyHudLabel.hidden = YES;
}

#pragma mark - Metal View & 4:3 Viewport (1000x750 centered in 1334x750)

- (void)setupMetalView {
    id<MTLDevice> device = MTLCreateSystemDefaultDevice();
    _metalView = [[MTKView alloc] initWithFrame:self.view.bounds device:device];
    _metalView.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;
    _metalView.delegate = self;
    _metalView.preferredFramesPerSecond = 60;
    _metalView.colorPixelFormat = MTLPixelFormatBGRA8Unorm;
    _metalView.clearColor = MTLClearColorMake(0.0, 0.0, 0.0, 1.0);
    _metalView.enableSetNeedsDisplay = NO;
    _metalView.paused = YES;

    if ([_metalView.layer isKindOfClass:[CAMetalLayer class]]) {
        CAMetalLayer* metalLayer = (CAMetalLayer*)_metalView.layer;
        metalLayer.pixelFormat = MTLPixelFormatBGRA8Unorm;
    }

    [self.view addSubview:_metalView];
}

- (void)setupTouchOverlay {
    _touchOverlay = [[TouchOverlayView alloc] initWithFrame:self.view.bounds];
    _touchOverlay.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;
    _touchOverlay.delegate = self;
    _touchOverlay.hidden = YES;
    [self.view addSubview:_touchOverlay];
}

- (CGRect)centeredGameViewportRectInBounds:(CGRect)bounds {
    CGFloat w = bounds.size.width;
    CGFloat h = bounds.size.height;
    if (w <= 0.0 || h <= 0.0) {
        return CGRectZero;
    }
    // 4:3 aspect-preserving viewport: on iPhone SE 2020 (667x375 pt / 1334x750 px),
    // this yields 500x375 pt (1000x750 px) centered, leaving 83.5 pt (167 px) per sidebar.
    CGFloat vpW = MIN(w, h * (4.0 / 3.0));
    CGFloat vpH = vpW * (3.0 / 4.0);
    return CGRectMake((w - vpW) * 0.5, (h - vpH) * 0.5, vpW, vpH);
}

- (void)updateViewportAndOverlayLayout {
    CGRect vpRect = [self centeredGameViewportRectInBounds:self.view.bounds];
    [_touchOverlay updateLayoutForViewportRect:vpRect];
}

#pragma mark - BYOC Asset Checker (Documents/MBAACC/ or Documents/)

- (NSArray<NSString*>*)requiredBYOCFilenames {
    return @[
        @"MBAA.exe",
        @"0000.p", @"0001.p", @"0002.p", @"0003.p",
        @"0004.p", @"0005.p", @"0006.p", @"0007.p", @"0008.p"
    ];
}

- (nullable NSString*)findCaseInsensitiveEntry:(NSString*)targetName inDirectory:(NSString*)dirPath {
    NSFileManager* fm = [NSFileManager defaultManager];
    NSArray<NSString*>* items = [fm contentsOfDirectoryAtPath:dirPath error:nil];
    for (NSString* item in items) {
        if ([item caseInsensitiveCompare:targetName] == NSOrderedSame) {
            return [dirPath stringByAppendingPathComponent:item];
        }
    }
    return nil;
}

- (NSString*)documentsDirectoryPath {
    NSArray<NSString*>* paths = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES);
    return paths.firstObject ?: NSTemporaryDirectory();
}

- (void)ensureDocumentsMBAACCFolderExists {
    NSString* mbaaccDir = [[self documentsDirectoryPath] stringByAppendingPathComponent:@"MBAACC"];
    NSFileManager* fm = [NSFileManager defaultManager];
    if (![fm fileExistsAtPath:mbaaccDir]) {
        [fm createDirectoryAtPath:mbaaccDir withIntermediateDirectories:YES attributes:nil error:nil];
    }
}

- (void)checkBYOCAssetsAndBootIfReady {
    [self ensureDocumentsMBAACCFolderExists];

    NSString* docsDir = [self documentsDirectoryPath];
    NSString* subDir = [docsDir stringByAppendingPathComponent:@"MBAACC"];

    // Prefer Documents/MBAACC/, fallback to Documents/ directly if user dropped files at root.
    NSArray<NSString*>* candidates = @[ subDir, docsDir ];
    NSString* chosenDir = subDir;
    NSInteger bestFoundCount = -1;

    for (NSString* dir in candidates) {
        NSInteger found = 0;
        for (NSString* req in [self requiredBYOCFilenames]) {
            if ([self findCaseInsensitiveEntry:req inDirectory:dir] != nil) {
                found++;
            }
        }
        if (found > bestFoundCount) {
            bestFoundCount = found;
            chosenDir = dir;
        }
    }

    self.resolvedAssetsDir = chosenDir;

    NSMutableArray<NSString*>* missing = [NSMutableArray array];
    NSMutableString* report = [NSMutableString string];
    NSFileManager* fm = [NSFileManager defaultManager];

    [report appendFormat:@"Thư mục kiểm tra / Active folder:\n%@\n\n", chosenDir];
    [report appendString:@"Tệp bắt buộc / Required BYOC files:\n"];

    for (NSString* req in [self requiredBYOCFilenames]) {
        NSString* resolved = [self findCaseInsensitiveEntry:req inDirectory:chosenDir];
        if (resolved != nil) {
            NSDictionary* attrs = [fm attributesOfItemAtPath:resolved error:nil];
            unsigned long long sizeMB = [attrs[NSFileSize] unsignedLongLongValue] / (1024ULL * 1024ULL);
            [report appendFormat:@"  [OK]      %@ (%llu MiB)\n", req, sizeMB];
        } else {
            [report appendFormat:@"  [MISSING] %@\n", req];
            [missing addObject:req];
        }
    }

    [report appendString:@"\nThư mục bổ sung / Optional asset folders:\n"];
    for (NSString* optDir in @[ @"System", @"Information", @"GRP", @"dat", @"Movie" ]) {
        NSString* resolved = [self findCaseInsensitiveEntry:optDir inDirectory:chosenDir];
        BOOL isDir = NO;
        BOOL exists = (resolved != nil && [fm fileExistsAtPath:resolved isDirectory:&isDir] && isDir);
        [report appendFormat:@"  %@ %@/\n", exists ? @"[OK]     " : @"[WARN]   ", optDir];
    }

    if (missing.count == 0) {
        _assetsReady = YES;
        _onboardingView.hidden = YES;
        _touchOverlay.hidden = NO;
        [self bootRuntimeEngineIfNeeded];
    } else {
        _assetsReady = NO;
        _metalView.paused = YES;
        _touchOverlay.hidden = YES;
        _onboardingView.hidden = NO;
        _onboardingStatusLabel.text = report;
    }
}

- (void)handleAppBecameActive:(NSNotification*)note {
    (void)note;
    if (!_assetsReady) {
        [self checkBYOCAssetsAndBootIfReady];
    }
}

#pragma mark - Onboarding UI (Bilingual Vietnamese / English)

- (void)setupOnboardingView {
    _onboardingView = [[UIView alloc] initWithFrame:self.view.bounds];
    _onboardingView.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;
    _onboardingView.backgroundColor = [UIColor colorWithRed:0.06 green:0.07 blue:0.10 alpha:1.0];

    UIScrollView* scroll = [[UIScrollView alloc] initWithFrame:self.view.bounds];
    scroll.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;
    [_onboardingView addSubview:scroll];

    UIStackView* stack = [[UIStackView alloc] init];
    stack.axis = UILayoutConstraintAxisVertical;
    stack.spacing = 10.0;
    stack.translatesAutoresizingMaskIntoConstraints = NO;
    [scroll addSubview:stack];

    [NSLayoutConstraint activateConstraints:@[
        [stack.topAnchor constraintEqualToAnchor:scroll.contentLayoutGuide.topAnchor constant:20.0],
        [stack.bottomAnchor constraintEqualToAnchor:scroll.contentLayoutGuide.bottomAnchor constant:-20.0],
        [stack.leadingAnchor constraintEqualToAnchor:scroll.frameLayoutGuide.leadingAnchor constant:28.0],
        [stack.trailingAnchor constraintEqualToAnchor:scroll.frameLayoutGuide.trailingAnchor constant:-28.0],
    ]];

    UILabel* title = [[UILabel alloc] init];
    title.text = @"MBAACC Recompiled — BYOC Asset Setup (iPhone SE 2020)";
    title.font = [UIFont systemFontOfSize:18.0 weight:UIFontWeightBold];
    title.textColor = [UIColor whiteColor];
    title.numberOfLines = 0;
    [stack addArrangedSubview:title];

    UILabel* guide = [[UILabel alloc] init];
    guide.numberOfLines = 0;
    guide.font = [UIFont systemFontOfSize:13.0 weight:UIFontWeightRegular];
    guide.textColor = [UIColor colorWithWhite:0.88 alpha:1.0];
    guide.text =
        @"VN: Ứng dụng không đính kèm tệp game bản quyền (BYOC). Hãy mở ứng dụng Tệp (Files) "
        @"trên iOS hoặc Finder -> Tệp trên macOS, chép MBAA.exe, 0000.p .. 0008.p, cùng thư mục "
        @"System/ và Information/ từ bản MBAACC PC vào thư mục: Trên iPhone -> MBAACC -> MBAACC/\n\n"
        @"EN: Bring Your Own Copy — copy MBAA.exe, 0000.p..0008.p, System/, and Information/ from "
        @"your legal PC installation into On My iPhone -> MBAACC -> MBAACC/ via iOS Files or macOS Finder.";
    [stack addArrangedSubview:guide];

    _onboardingStatusLabel = [[UILabel alloc] init];
    _onboardingStatusLabel.numberOfLines = 0;
    _onboardingStatusLabel.font = [UIFont monospacedSystemFontOfSize:11.5 weight:UIFontWeightRegular];
    _onboardingStatusLabel.textColor = [UIColor colorWithRed:0.72 green:0.90 blue:1.0 alpha:1.0];
    _onboardingStatusLabel.backgroundColor = [UIColor colorWithWhite:0.12 alpha:1.0];
    _onboardingStatusLabel.layer.cornerRadius = 8.0;
    _onboardingStatusLabel.layer.masksToBounds = YES;
    [stack addArrangedSubview:_onboardingStatusLabel];

    UIButton* rescanBtn = [UIButton buttonWithType:UIButtonTypeSystem];
    UIButtonConfiguration* rescanCfg = [UIButtonConfiguration filledButtonConfiguration];
    rescanCfg.title = @"Kiểm tra lại / Re-scan Documents/MBAACC/";
    rescanCfg.baseBackgroundColor = [UIColor colorWithRed:0.16 green:0.48 blue:0.92 alpha:1.0];
    rescanCfg.baseForegroundColor = [UIColor whiteColor];
    rescanCfg.cornerStyle = UIButtonConfigurationCornerStyleMedium;
    rescanCfg.contentInsets = NSDirectionalEdgeInsetsMake(12, 18, 12, 18);
    rescanBtn.configuration = rescanCfg;
    [rescanBtn addTarget:self action:@selector(onRescanTapped) forControlEvents:UIControlEventTouchUpInside];
    [stack addArrangedSubview:rescanBtn];

    [self.view addSubview:_onboardingView];
}

- (void)onRescanTapped {
    [self checkBYOCAssetsAndBootIfReady];
}

#pragma mark - Pause Overlay

- (void)setupPauseOverlay {
    _pauseOverlayView = [[UIView alloc] initWithFrame:self.view.bounds];
    _pauseOverlayView.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;
    _pauseOverlayView.backgroundColor = [UIColor colorWithWhite:0.0 alpha:0.68];
    _pauseOverlayView.hidden = YES;

    UIStackView* card = [[UIStackView alloc] init];
    card.axis = UILayoutConstraintAxisVertical;
    card.spacing = 8.0;
    card.alignment = UIStackViewAlignmentFill;
    card.translatesAutoresizingMaskIntoConstraints = NO;
    card.backgroundColor = [UIColor colorWithWhite:0.12 alpha:0.95];
    card.layer.cornerRadius = 14.0;
    card.layoutMargins = UIEdgeInsetsMake(14, 18, 14, 18);
    card.layoutMarginsRelativeArrangement = YES;
    [_pauseOverlayView addSubview:card];

    [NSLayoutConstraint activateConstraints:@[
        [card.centerXAnchor constraintEqualToAnchor:_pauseOverlayView.centerXAnchor],
        [card.centerYAnchor constraintEqualToAnchor:_pauseOverlayView.centerYAnchor],
        [card.widthAnchor constraintEqualToConstant:460.0],
    ]];

    UILabel* label = [[UILabel alloc] init];
    label.text = @"PAUSED / TẠM DỪNG";
    label.textAlignment = NSTextAlignmentCenter;
    label.textColor = [UIColor whiteColor];
    label.font = [UIFont systemFontOfSize:16.0 weight:UIFontWeightBold];
    [card addArrangedSubview:label];

    _pauseDebugTextView = [[UITextView alloc] init];
    _pauseDebugTextView.editable = NO;
    _pauseDebugTextView.selectable = YES;
    _pauseDebugTextView.font = [UIFont monospacedSystemFontOfSize:10.5 weight:UIFontWeightRegular];
    _pauseDebugTextView.textColor = [UIColor colorWithRed:0.76 green:0.94 blue:1.0 alpha:1.0];
    _pauseDebugTextView.backgroundColor = [UIColor colorWithWhite:0.06 alpha:1.0];
    _pauseDebugTextView.layer.cornerRadius = 8.0;
    _pauseDebugTextView.textContainerInset = UIEdgeInsetsMake(6, 6, 6, 6);
    _pauseDebugTextView.text = @"Waiting for RuntimeEngine telemetry...";
    [_pauseDebugTextView.heightAnchor constraintEqualToConstant:84.0].active = YES;
    [card addArrangedSubview:_pauseDebugTextView];

    UIButton* resumeBtn = [UIButton buttonWithType:UIButtonTypeSystem];
    UIButtonConfiguration* resumeCfg = [UIButtonConfiguration filledButtonConfiguration];
    resumeCfg.title = @"Resume / Tiếp tục";
    resumeCfg.baseBackgroundColor = [UIColor colorWithRed:0.18 green:0.55 blue:0.92 alpha:1.0];
    resumeCfg.baseForegroundColor = [UIColor whiteColor];
    resumeCfg.cornerStyle = UIButtonConfigurationCornerStyleMedium;
    resumeCfg.contentInsets = NSDirectionalEdgeInsetsMake(8, 14, 8, 14);
    resumeBtn.configuration = resumeCfg;
    [resumeBtn addTarget:self action:@selector(onResumeTapped) forControlEvents:UIControlEventTouchUpInside];
    [card addArrangedSubview:resumeBtn];

    _debugCopyButton = [UIButton buttonWithType:UIButtonTypeSystem];
    UIButtonConfiguration* copyCfg = [UIButtonConfiguration filledButtonConfiguration];
    copyCfg.title = @"Copy Debug Log / Chép Log";
    copyCfg.baseBackgroundColor = [UIColor colorWithRed:0.16 green:0.46 blue:0.32 alpha:1.0];
    copyCfg.baseForegroundColor = [UIColor whiteColor];
    copyCfg.cornerStyle = UIButtonConfigurationCornerStyleMedium;
    copyCfg.contentInsets = NSDirectionalEdgeInsetsMake(8, 14, 8, 14);
    _debugCopyButton.configuration = copyCfg;
    [_debugCopyButton addTarget:self action:@selector(onCopyDebugLogTapped) forControlEvents:UIControlEventTouchUpInside];
    [card addArrangedSubview:_debugCopyButton];

    UIButton* trimBtn = [UIButton buttonWithType:UIButtonTypeSystem];
    UIButtonConfiguration* trimCfg = [UIButtonConfiguration filledButtonConfiguration];
    trimCfg.title = @"Trim GPU Memory Cache";
    trimCfg.baseBackgroundColor = [UIColor colorWithWhite:0.22 alpha:1.0];
    trimCfg.baseForegroundColor = [UIColor whiteColor];
    trimCfg.cornerStyle = UIButtonConfigurationCornerStyleMedium;
    trimCfg.contentInsets = NSDirectionalEdgeInsetsMake(8, 14, 8, 14);
    trimBtn.configuration = trimCfg;
    [trimBtn addTarget:self action:@selector(onTrimMemoryTapped) forControlEvents:UIControlEventTouchUpInside];
    [card addArrangedSubview:trimBtn];

    UIButton* lobbyBtn = [UIButton buttonWithType:UIButtonTypeSystem];
    UIButtonConfiguration* lobbyCfg = [UIButtonConfiguration filledButtonConfiguration];
    lobbyCfg.title = @"Server Lobby (CCCaster v3.1)";
    lobbyCfg.baseBackgroundColor = [UIColor colorWithRed:0.50 green:0.28 blue:0.78 alpha:1.0];
    lobbyCfg.baseForegroundColor = [UIColor whiteColor];
    lobbyCfg.cornerStyle = UIButtonConfigurationCornerStyleMedium;
    lobbyCfg.contentInsets = NSDirectionalEdgeInsetsMake(8, 14, 8, 14);
    lobbyBtn.configuration = lobbyCfg;
    [lobbyBtn addTarget:self action:@selector(onLobbyButtonTapped) forControlEvents:UIControlEventTouchUpInside];
    [card addArrangedSubview:lobbyBtn];

    [self.view addSubview:_pauseOverlayView];
}

- (void)refreshPauseDebugSummary {
    if (_engine && _engineStarted) {
        std::string summary = _engine->debug_summary();
        NSString* text = [NSString stringWithUTF8String:summary.c_str()];
        _pauseDebugTextView.text = text ?: @"(unable to decode debug summary)";
    } else {
        _pauseDebugTextView.text = @"RuntimeEngine is not started yet.";
    }
}

- (void)onCopyDebugLogTapped {
    [self refreshPauseDebugSummary];
    [UIPasteboard generalPasteboard].string = _pauseDebugTextView.text ?: @"";
    UIButtonConfiguration* cfg = _debugCopyButton.configuration;
    cfg.title = @"Copied! / Đã chép";
    _debugCopyButton.configuration = cfg;
    __weak GameViewController* weakSelf = self;
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.5 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        GameViewController* strongSelf = weakSelf;
        if (!strongSelf) return;
        UIButtonConfiguration* restore = strongSelf.debugCopyButton.configuration;
        restore.title = @"Copy Debug Log / Chép Log";
        strongSelf.debugCopyButton.configuration = restore;
    });
}

- (void)onResumeTapped {
    [self closeLobbyPanel];
    _pausedByUser = NO;
    _pauseOverlayView.hidden = YES;
    self.metalView.paused = (_pausedBySystem || !_assetsReady);
}

- (void)onTrimMemoryTapped {
    if (_engine && _engineStarted) {
        _engine->handle_memory_warning();
        [self refreshPauseDebugSummary];
    }
}

#pragma mark - Server Lobby (CCCaster v3.1) Panel & HUD

- (UIColor*)lobbyFieldBackgroundColor {
    return [UIColor colorWithWhite:0.22 alpha:1.0];
}

- (UITextField*)makeLobbyFieldWithText:(NSString*)text
                           placeholder:(NSString*)placeholder
                              keyboard:(UIKeyboardType)keyboard {
    UITextField* field = [[UITextField alloc] init];
    field.text = text;
    field.attributedPlaceholder = [[NSAttributedString alloc]
        initWithString:placeholder
            attributes:@{ NSForegroundColorAttributeName : [UIColor colorWithWhite:1.0 alpha:0.35] }];
    field.font = [UIFont monospacedSystemFontOfSize:13.0 weight:UIFontWeightRegular];
    field.textColor = [UIColor whiteColor];
    field.backgroundColor = [self lobbyFieldBackgroundColor];
    field.layer.cornerRadius = 6.0;
    field.borderStyle = UITextBorderStyleNone;
    field.keyboardType = keyboard;
    field.keyboardAppearance = UIKeyboardAppearanceDark;
    field.returnKeyType = UIReturnKeyDone;
    field.autocapitalizationType = UITextAutocapitalizationTypeNone;
    field.autocorrectionType = UITextAutocorrectionTypeNo;
    field.spellCheckingType = UITextSpellCheckingTypeNo;
    field.clearButtonMode = UITextFieldViewModeWhileEditing;
    field.leftView = [[UIView alloc] initWithFrame:CGRectMake(0, 0, 7, 1)];
    field.leftViewMode = UITextFieldViewModeAlways;
    field.delegate = self;
    [field.heightAnchor constraintEqualToConstant:30.0].active = YES;
    return field;
}

- (UIStackView*)wrapLobbyField:(UITextField*)field caption:(NSString*)caption {
    UILabel* cap = [[UILabel alloc] init];
    cap.text = caption;
    cap.font = [UIFont systemFontOfSize:10.0 weight:UIFontWeightSemibold];
    cap.textColor = [UIColor colorWithWhite:1.0 alpha:0.62];
    UIStackView* v = [[UIStackView alloc] initWithArrangedSubviews:@[ cap, field ]];
    v.axis = UILayoutConstraintAxisVertical;
    v.spacing = 2.0;
    return v;
}

- (UIButton*)makeLobbyActionButtonWithTitle:(NSString*)title color:(UIColor*)color action:(SEL)action {
    UIButton* btn = [UIButton buttonWithType:UIButtonTypeSystem];
    UIButtonConfiguration* cfg = [UIButtonConfiguration filledButtonConfiguration];
    cfg.title = title;
    cfg.baseBackgroundColor = color;
    cfg.baseForegroundColor = [UIColor whiteColor];
    cfg.cornerStyle = UIButtonConfigurationCornerStyleMedium;
    cfg.contentInsets = NSDirectionalEdgeInsetsMake(7, 8, 7, 8);
    cfg.titleTextAttributesTransformer = ^NSDictionary<NSAttributedStringKey, id>*(NSDictionary<NSAttributedStringKey, id>* attrs) {
        NSMutableDictionary<NSAttributedStringKey, id>* out = [NSMutableDictionary dictionaryWithDictionary:attrs];
        out[NSFontAttributeName] = [UIFont systemFontOfSize:12.5 weight:UIFontWeightSemibold];
        return out;
    };
    btn.configuration = cfg;
    [btn addTarget:self action:action forControlEvents:UIControlEventTouchUpInside];
    return btn;
}

- (void)setupLobbyUI {
    _publicRoomCodes = [NSMutableArray array];
    _roomPlayerTargets = [NSMutableArray array];
    _lastPublicRoomsSignature = nil;
    _lastPlayersSignature = nil;

    NSUserDefaults* defaults = [NSUserDefaults standardUserDefaults];
    mbaa_recomp::LobbyConfig base{};

    NSString* defaultServer = [NSString stringWithFormat:@"%s:%u",
        mbaa_recomp::kCccasterDefaultLobbyHost, (unsigned)mbaa_recomp::kCccasterDefaultLobbyPort];
    NSString* savedServer = [defaults stringForKey:kLobbyDefaultsServer];
    if (savedServer.length == 0) savedServer = defaultServer;
    NSString* savedName = [defaults stringForKey:kLobbyDefaultsName];
    if (savedName.length == 0) savedName = LobbyNSString(base.player_name);
    NSString* savedCode = [defaults stringForKey:kLobbyDefaultsCode] ?: @"";
    NSString* savedDelay = [defaults stringForKey:kLobbyDefaultsDelay];
    if (savedDelay.length == 0) savedDelay = @"Auto";
    NSString* savedRollback = [defaults stringForKey:kLobbyDefaultsRollback];
    if (savedRollback.length == 0) savedRollback = [NSString stringWithFormat:@"%d", base.max_rollback];

    // --- Live HUD pill (top-center, hidden while offline, never intercepts touches) ---
    _lobbyHudLabel = [[UILabel alloc] init];
    _lobbyHudLabel.translatesAutoresizingMaskIntoConstraints = NO;
    _lobbyHudLabel.font = [UIFont monospacedSystemFontOfSize:10.0 weight:UIFontWeightSemibold];
    _lobbyHudLabel.textColor = [UIColor colorWithWhite:1.0 alpha:0.92];
    _lobbyHudLabel.backgroundColor = [UIColor colorWithWhite:0.0 alpha:0.52];
    _lobbyHudLabel.textAlignment = NSTextAlignmentCenter;
    _lobbyHudLabel.layer.cornerRadius = 8.0;
    _lobbyHudLabel.layer.masksToBounds = YES;
    _lobbyHudLabel.userInteractionEnabled = NO;
    _lobbyHudLabel.hidden = YES;
    [self.view addSubview:_lobbyHudLabel];
    [NSLayoutConstraint activateConstraints:@[
        [_lobbyHudLabel.centerXAnchor constraintEqualToAnchor:self.view.centerXAnchor],
        [_lobbyHudLabel.topAnchor constraintEqualToAnchor:self.view.safeAreaLayoutGuide.topAnchor constant:2.0],
        [_lobbyHudLabel.heightAnchor constraintEqualToConstant:17.0],
    ]];

    // --- Panel: dim backdrop + compact scrollable card ---
    _lobbyPanelView = [[UIView alloc] initWithFrame:self.view.bounds];
    _lobbyPanelView.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;
    _lobbyPanelView.backgroundColor = [UIColor colorWithWhite:0.0 alpha:0.74];
    _lobbyPanelView.hidden = YES;
    [self.view addSubview:_lobbyPanelView];

    UITapGestureRecognizer* backgroundTap =
        [[UITapGestureRecognizer alloc] initWithTarget:self action:@selector(onLobbyBackgroundTapped)];
    backgroundTap.cancelsTouchesInView = NO;
    backgroundTap.delegate = self;
    [_lobbyPanelView addGestureRecognizer:backgroundTap];

    UIView* card = [[UIView alloc] init];
    card.translatesAutoresizingMaskIntoConstraints = NO;
    card.backgroundColor = [UIColor colorWithWhite:0.12 alpha:0.97];
    card.layer.cornerRadius = 14.0;
    card.layer.masksToBounds = YES;
    card.overrideUserInterfaceStyle = UIUserInterfaceStyleDark;
    [_lobbyPanelView addSubview:card];

    UILayoutGuide* safe = _lobbyPanelView.safeAreaLayoutGuide;
    NSLayoutConstraint* preferredHeight = [card.heightAnchor constraintEqualToConstant:340.0];
    preferredHeight.priority = 750;
    NSLayoutConstraint* preferredWidth = [card.widthAnchor constraintEqualToConstant:540.0];
    preferredWidth.priority = 750;
    NSLayoutConstraint* preferredCenterY = [card.centerYAnchor constraintEqualToAnchor:_lobbyPanelView.centerYAnchor];
    preferredCenterY.priority = 500;
    [NSLayoutConstraint activateConstraints:@[
        [card.centerXAnchor constraintEqualToAnchor:_lobbyPanelView.centerXAnchor],
        preferredWidth,
        [card.widthAnchor constraintLessThanOrEqualToConstant:540.0],
        [card.leadingAnchor constraintGreaterThanOrEqualToAnchor:safe.leadingAnchor constant:12.0],
        [card.trailingAnchor constraintLessThanOrEqualToAnchor:safe.trailingAnchor constant:-12.0],
        [card.topAnchor constraintGreaterThanOrEqualToAnchor:safe.topAnchor constant:6.0],
        [card.bottomAnchor constraintLessThanOrEqualToAnchor:safe.bottomAnchor constant:-6.0],
        // Keep the card clear of the software keyboard (iPhone SE landscape).
        [card.bottomAnchor constraintLessThanOrEqualToAnchor:self.view.keyboardLayoutGuide.topAnchor constant:-6.0],
        preferredHeight,
        preferredCenterY,
    ]];

    UILabel* title = [[UILabel alloc] init];
    title.translatesAutoresizingMaskIntoConstraints = NO;
    title.text = @"Server Lobby (CCCaster v3.1)";
    title.textColor = [UIColor whiteColor];
    title.font = [UIFont systemFontOfSize:14.0 weight:UIFontWeightBold];
    [card addSubview:title];

    UIButton* headerCloseBtn = [self makeLobbyActionButtonWithTitle:@"Close / Đóng"
                                                             color:[UIColor colorWithWhite:0.28 alpha:1.0]
                                                            action:@selector(onLobbyCloseTapped)];
    headerCloseBtn.translatesAutoresizingMaskIntoConstraints = NO;
    [card addSubview:headerCloseBtn];

    _lobbyScrollView = [[UIScrollView alloc] init];
    _lobbyScrollView.translatesAutoresizingMaskIntoConstraints = NO;
    _lobbyScrollView.keyboardDismissMode = UIScrollViewKeyboardDismissModeInteractive;
    _lobbyScrollView.alwaysBounceVertical = YES;
    [card addSubview:_lobbyScrollView];

    [NSLayoutConstraint activateConstraints:@[
        [title.topAnchor constraintEqualToAnchor:card.topAnchor constant:10.0],
        [title.leadingAnchor constraintEqualToAnchor:card.leadingAnchor constant:14.0],
        [headerCloseBtn.centerYAnchor constraintEqualToAnchor:title.centerYAnchor],
        [headerCloseBtn.trailingAnchor constraintEqualToAnchor:card.trailingAnchor constant:-12.0],
        [title.trailingAnchor constraintLessThanOrEqualToAnchor:headerCloseBtn.leadingAnchor constant:-8.0],
        [_lobbyScrollView.topAnchor constraintEqualToAnchor:title.bottomAnchor constant:8.0],
        [_lobbyScrollView.leadingAnchor constraintEqualToAnchor:card.leadingAnchor],
        [_lobbyScrollView.trailingAnchor constraintEqualToAnchor:card.trailingAnchor],
        [_lobbyScrollView.bottomAnchor constraintEqualToAnchor:card.bottomAnchor],
    ]];

    UIStackView* form = [[UIStackView alloc] init];
    form.axis = UILayoutConstraintAxisVertical;
    form.spacing = 8.0;
    form.translatesAutoresizingMaskIntoConstraints = NO;
    [_lobbyScrollView addSubview:form];
    [NSLayoutConstraint activateConstraints:@[
        [form.topAnchor constraintEqualToAnchor:_lobbyScrollView.contentLayoutGuide.topAnchor constant:2.0],
        [form.bottomAnchor constraintEqualToAnchor:_lobbyScrollView.contentLayoutGuide.bottomAnchor constant:-12.0],
        [form.leadingAnchor constraintEqualToAnchor:_lobbyScrollView.frameLayoutGuide.leadingAnchor constant:14.0],
        [form.trailingAnchor constraintEqualToAnchor:_lobbyScrollView.frameLayoutGuide.trailingAnchor constant:-14.0],
    ]];

    // Settings row: Name | Server | Delay | Rollback
    _lobbyNameField = [self makeLobbyFieldWithText:savedName placeholder:@"Name" keyboard:UIKeyboardTypeDefault];
    _lobbyServerField = [self makeLobbyFieldWithText:savedServer placeholder:defaultServer
                                            keyboard:UIKeyboardTypeNumbersAndPunctuation];
    _lobbyDelayField = [self makeLobbyFieldWithText:savedDelay placeholder:@"Auto" keyboard:UIKeyboardTypeDefault];
    _lobbyRollbackField = [self makeLobbyFieldWithText:savedRollback placeholder:@"0-15"
                                              keyboard:UIKeyboardTypeNumbersAndPunctuation];

    UIStackView* nameBox = [self wrapLobbyField:_lobbyNameField caption:@"NAME / TÊN"];
    UIStackView* serverBox = [self wrapLobbyField:_lobbyServerField caption:@"LOBBY SERVER"];
    UIStackView* delayBox = [self wrapLobbyField:_lobbyDelayField caption:@"DELAY"];
    UIStackView* rbBox = [self wrapLobbyField:_lobbyRollbackField caption:@"ROLLBACK"];
    NSLayoutConstraint* delayW = [delayBox.widthAnchor constraintEqualToConstant:66.0];
    delayW.priority = UILayoutPriorityDefaultHigh;
    delayW.active = YES;
    NSLayoutConstraint* rbW = [rbBox.widthAnchor constraintEqualToConstant:66.0];
    rbW.priority = UILayoutPriorityDefaultHigh;
    rbW.active = YES;
    NSLayoutConstraint* serverW = [serverBox.widthAnchor constraintEqualToConstant:168.0];
    serverW.priority = UILayoutPriorityDefaultHigh;
    serverW.active = YES;
    [nameBox setContentHuggingPriority:UILayoutPriorityDefaultLow forAxis:UILayoutConstraintAxisHorizontal];
    UIStackView* settingsRow = [[UIStackView alloc] initWithArrangedSubviews:@[ nameBox, serverBox, delayBox, rbBox ]];
    settingsRow.axis = UILayoutConstraintAxisHorizontal;
    settingsRow.spacing = 6.0;
    settingsRow.alignment = UIStackViewAlignmentTop;
    [form addArrangedSubview:settingsRow];

    // --- Section A: Create Room or Join by Room Code (!in_room) ---
    _lobbyEntrySection = [[UIStackView alloc] init];
    _lobbyEntrySection.axis = UILayoutConstraintAxisVertical;
    _lobbyEntrySection.spacing = 8.0;

    _lobbyCreatePrivateButton = [self makeLobbyActionButtonWithTitle:@"Create Private / Tạo phòng riêng"
                                                                color:[UIColor colorWithRed:0.50 green:0.28 blue:0.78 alpha:1.0]
                                                               action:@selector(onLobbyCreatePrivateTapped)];
    _lobbyCreatePublicButton = [self makeLobbyActionButtonWithTitle:@"Create Public / Phòng công khai"
                                                               color:[UIColor colorWithRed:0.18 green:0.55 blue:0.92 alpha:1.0]
                                                              action:@selector(onLobbyCreatePublicTapped)];
    UIStackView* createRow = [[UIStackView alloc] initWithArrangedSubviews:@[ _lobbyCreatePrivateButton, _lobbyCreatePublicButton ]];
    createRow.axis = UILayoutConstraintAxisHorizontal;
    createRow.spacing = 8.0;
    createRow.distribution = UIStackViewDistributionFillEqually;
    [_lobbyEntrySection addArrangedSubview:createRow];

    _lobbyCodeField = [self makeLobbyFieldWithText:savedCode placeholder:@"Code 2-8 chars (e.g. ABC123)"
                                          keyboard:UIKeyboardTypeASCIICapable];
    _lobbyCodeField.autocapitalizationType = UITextAutocapitalizationTypeAllCharacters;
    UIStackView* codeBox = [self wrapLobbyField:_lobbyCodeField caption:@"ROOM CODE / MÃ PHÒNG"];
    _lobbyJoinCodeButton = [self makeLobbyActionButtonWithTitle:@"Join Code / Vào phòng"
                                                           color:[UIColor colorWithRed:0.16 green:0.58 blue:0.36 alpha:1.0]
                                                          action:@selector(onLobbyJoinCodeTapped)];
    NSLayoutConstraint* joinW = [_lobbyJoinCodeButton.widthAnchor constraintEqualToConstant:176.0];
    joinW.priority = UILayoutPriorityDefaultHigh;
    joinW.active = YES;
    UIStackView* joinRow = [[UIStackView alloc] initWithArrangedSubviews:@[ codeBox, _lobbyJoinCodeButton ]];
    joinRow.axis = UILayoutConstraintAxisHorizontal;
    joinRow.spacing = 8.0;
    joinRow.alignment = UIStackViewAlignmentBottom;
    [_lobbyEntrySection addArrangedSubview:joinRow];

    // Public rooms list header + Refresh button
    UILabel* pubHdr = [[UILabel alloc] init];
    pubHdr.text = @"PUBLIC ROOMS / PHÒNG CÔNG KHAI";
    pubHdr.font = [UIFont systemFontOfSize:10.5 weight:UIFontWeightSemibold];
    pubHdr.textColor = [UIColor colorWithWhite:1.0 alpha:0.65];
    _lobbyRefreshPublicButton = [self makeLobbyActionButtonWithTitle:@"Refresh / Tìm phòng"
                                                                color:[UIColor colorWithWhite:0.26 alpha:1.0]
                                                               action:@selector(onLobbyRefreshPublicTapped)];
    [_lobbyRefreshPublicButton.widthAnchor constraintEqualToConstant:156.0].active = YES;
    UIStackView* pubHeaderRow = [[UIStackView alloc] initWithArrangedSubviews:@[ pubHdr, _lobbyRefreshPublicButton ]];
    pubHeaderRow.axis = UILayoutConstraintAxisHorizontal;
    pubHeaderRow.spacing = 8.0;
    pubHeaderRow.alignment = UIStackViewAlignmentCenter;
    [_lobbyEntrySection addArrangedSubview:pubHeaderRow];

    _lobbyPublicRoomsStack = [[UIStackView alloc] init];
    _lobbyPublicRoomsStack.axis = UILayoutConstraintAxisVertical;
    _lobbyPublicRoomsStack.spacing = 4.0;
    [_lobbyEntrySection addArrangedSubview:_lobbyPublicRoomsStack];

    [form addArrangedSubview:_lobbyEntrySection];

    // --- Section B: Inside Room (Code badge, Host Match, Player list, Leave) ---
    _lobbyRoomSection = [[UIStackView alloc] init];
    _lobbyRoomSection.axis = UILayoutConstraintAxisVertical;
    _lobbyRoomSection.spacing = 8.0;
    _lobbyRoomSection.hidden = YES;

    _lobbyRoomCodeLabel = [[UILabel alloc] init];
    _lobbyRoomCodeLabel.text = @"Room: -";
    _lobbyRoomCodeLabel.font = [UIFont monospacedSystemFontOfSize:14.0 weight:UIFontWeightBold];
    _lobbyRoomCodeLabel.textColor = [UIColor colorWithRed:0.62 green:0.92 blue:1.0 alpha:1.0];

    _lobbyCopyCodeButton = [self makeLobbyActionButtonWithTitle:@"Copy Code"
                                                           color:[UIColor colorWithWhite:0.26 alpha:1.0]
                                                          action:@selector(onLobbyCopyCodeTapped)];
    [_lobbyCopyCodeButton.widthAnchor constraintEqualToConstant:110.0].active = YES;
    UIStackView* codeHdrRow = [[UIStackView alloc] initWithArrangedSubviews:@[ _lobbyRoomCodeLabel, _lobbyCopyCodeButton ]];
    codeHdrRow.axis = UILayoutConstraintAxisHorizontal;
    codeHdrRow.spacing = 8.0;
    codeHdrRow.alignment = UIStackViewAlignmentCenter;
    [_lobbyRoomSection addArrangedSubview:codeHdrRow];

    _lobbyHostMatchButton = [self makeLobbyActionButtonWithTitle:@"Host Match (:46318) / Chờ đối thủ"
                                                            color:[UIColor colorWithRed:0.18 green:0.55 blue:0.92 alpha:1.0]
                                                           action:@selector(onLobbyHostMatchTapped)];
    _lobbyLeaveRoomButton = [self makeLobbyActionButtonWithTitle:@"Leave / Rời phòng"
                                                            color:[UIColor colorWithRed:0.72 green:0.22 blue:0.22 alpha:1.0]
                                                           action:@selector(onLobbyLeaveRoomTapped)];
    [_lobbyLeaveRoomButton.widthAnchor constraintEqualToConstant:148.0].active = YES;
    UIStackView* roomActionsRow = [[UIStackView alloc] initWithArrangedSubviews:@[ _lobbyHostMatchButton, _lobbyLeaveRoomButton ]];
    roomActionsRow.axis = UILayoutConstraintAxisHorizontal;
    roomActionsRow.spacing = 8.0;
    [_lobbyRoomSection addArrangedSubview:roomActionsRow];

    UILabel* playersHdr = [[UILabel alloc] init];
    playersHdr.text = @"PLAYERS IN ROOM / NGƯỜI CHƠI TRONG PHÒNG";
    playersHdr.font = [UIFont systemFontOfSize:10.5 weight:UIFontWeightSemibold];
    playersHdr.textColor = [UIColor colorWithWhite:1.0 alpha:0.65];
    [_lobbyRoomSection addArrangedSubview:playersHdr];

    _lobbyPlayersStack = [[UIStackView alloc] init];
    _lobbyPlayersStack.axis = UILayoutConstraintAxisVertical;
    _lobbyPlayersStack.spacing = 4.0;
    [_lobbyRoomSection addArrangedSubview:_lobbyPlayersStack];

    [form addArrangedSubview:_lobbyRoomSection];

    // Live status box
    _lobbyStatusTextView = [[UITextView alloc] init];
    _lobbyStatusTextView.editable = NO;
    _lobbyStatusTextView.selectable = NO;
    _lobbyStatusTextView.scrollEnabled = NO;
    _lobbyStatusTextView.font = [UIFont monospacedSystemFontOfSize:10.5 weight:UIFontWeightRegular];
    _lobbyStatusTextView.textColor = [UIColor colorWithRed:0.76 green:0.94 blue:1.0 alpha:1.0];
    _lobbyStatusTextView.backgroundColor = [UIColor colorWithWhite:0.06 alpha:1.0];
    _lobbyStatusTextView.layer.cornerRadius = 8.0;
    _lobbyStatusTextView.textContainerInset = UIEdgeInsetsMake(6, 6, 6, 6);
    _lobbyStatusTextView.text = @"State: Offline";
    [form addArrangedSubview:_lobbyStatusTextView];

    UILabel* hint = [[UILabel alloc] init];
    hint.numberOfLines = 0;
    hint.font = [UIFont systemFontOfSize:10.0 weight:UIFontWeightRegular];
    hint.textColor = [UIColor colorWithWhite:1.0 alpha:0.5];
    hint.text = @"CCCaster v3.1 Server Lobby (150.230.44.244:3502). Đóng bảng rồi bấm Resume để vào game khi trận bắt đầu.";
    [form addArrangedSubview:hint];
}

- (void)onLobbyButtonTapped {
    [self.view endEditing:YES];
    _lobbyFormMessage = nil;
    _lobbyPanelView.hidden = NO;
    [self.view bringSubviewToFront:_lobbyPanelView];
    [_lobbyScrollView setContentOffset:CGPointZero animated:NO];
    [self refreshLobbyUI];
}

- (void)closeLobbyPanel {
    [self.view endEditing:YES];
    _lobbyPanelView.hidden = YES;
}

- (void)onLobbyCloseTapped {
    [self closeLobbyPanel];
}

- (void)onLobbyBackgroundTapped {
    [self.view endEditing:YES];
}

- (BOOL)gestureRecognizer:(UIGestureRecognizer*)gestureRecognizer shouldReceiveTouch:(UITouch*)touch {
    (void)gestureRecognizer;
    return ![touch.view isKindOfClass:[UIControl class]];
}

- (BOOL)textFieldShouldReturn:(UITextField*)textField {
    [textField resignFirstResponder];
    return YES;
}

- (void)textFieldDidBeginEditing:(UITextField*)textField {
    __weak GameViewController* weakSelf = self;
    __weak UITextField* weakField = textField;
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.30 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        GameViewController* strongSelf = weakSelf;
        UITextField* field = weakField;
        if (!strongSelf || !field || !field.isFirstResponder) return;
        CGRect r = [strongSelf.lobbyScrollView convertRect:field.bounds fromView:field];
        [strongSelf.lobbyScrollView scrollRectToVisible:CGRectInset(r, 0.0, -14.0) animated:YES];
    });
}

- (BOOL)buildLobbyConfig:(mbaa_recomp::LobbyConfig*)outConfig
             requireCode:(BOOL)requireCode
                   error:(NSString**)outError {
    NSCharacterSet* ws = [NSCharacterSet whitespaceAndNewlineCharacterSet];

    std::string serverHost;
    uint16_t serverPort = mbaa_recomp::kCccasterDefaultLobbyPort;
    if (!LobbyParseServerHostPort(_lobbyServerField.text, serverHost, serverPort)) {
        *outError = @"Server must be host:port (e.g. 150.230.44.244:3502).";
        return NO;
    }

    NSString* name = [_lobbyNameField.text stringByTrimmingCharactersInSet:ws];
    if (name.length > kLobbyMaxNameLength) name = [name substringToIndex:kLobbyMaxNameLength];
    if (name.length == 0) name = LobbyNSString(mbaa_recomp::LobbyConfig{}.player_name);

    int delay = -1;
    NSString* delayText = [[_lobbyDelayField.text stringByTrimmingCharactersInSet:ws] lowercaseString];
    if (delayText.length != 0 && ![delayText isEqualToString:@"auto"]) {
        if (!LobbyParseInt(delayText, 0, kLobbyUiMaxDelay, &delay)) {
            *outError = @"Delay must be Auto or 0..10.";
            return NO;
        }
    }

    int rollback = 0;
    NSString* rollbackText = [_lobbyRollbackField.text stringByTrimmingCharactersInSet:ws];
    if (!LobbyParseInt(rollbackText, 0, kLobbyUiMaxRollback, &rollback)) {
        *outError = @"Rollback must be 0..15.";
        return NO;
    }

    NSString* code = [_lobbyCodeField.text stringByTrimmingCharactersInSet:ws];
    std::string cleanCode = mbaa_recomp::normalize_lobby_code(code.UTF8String ? code.UTF8String : "");
    if (requireCode && !mbaa_recomp::is_valid_lobby_code(cleanCode)) {
        *outError = @"Room code must be 2-8 letters/numbers.";
        return NO;
    }

    mbaa_recomp::LobbyConfig cfg{};
    cfg.server_host  = serverHost;
    cfg.server_port  = serverPort;
    cfg.player_name  = std::string(name.UTF8String ? name.UTF8String : "iOS");
    cfg.room_code    = cleanCode;
    cfg.delay_frames = delay;
    cfg.max_rollback = rollback;
    *outConfig = cfg;

    NSString* normalizedServer = [NSString stringWithFormat:@"%s:%u", serverHost.c_str(), (unsigned)serverPort];
    _lobbyServerField.text = normalizedServer;
    _lobbyNameField.text = name;
    _lobbyDelayField.text = (delay < 0) ? @"Auto" : [NSString stringWithFormat:@"%d", delay];
    _lobbyRollbackField.text = [NSString stringWithFormat:@"%d", rollback];
    if (requireCode) {
        _lobbyCodeField.text = LobbyNSString(cleanCode);
    }

    NSUserDefaults* defaults = [NSUserDefaults standardUserDefaults];
    [defaults setObject:normalizedServer forKey:kLobbyDefaultsServer];
    [defaults setObject:name forKey:kLobbyDefaultsName];
    [defaults setObject:_lobbyDelayField.text forKey:kLobbyDefaultsDelay];
    [defaults setObject:_lobbyRollbackField.text forKey:kLobbyDefaultsRollback];
    if (requireCode) {
        [defaults setObject:_lobbyCodeField.text forKey:kLobbyDefaultsCode];
    }
    return YES;
}

- (void)startCreateRoomPrivate:(BOOL)isPrivate {
    [self.view endEditing:YES];
    if (!_engine || !_engineStarted) {
        _lobbyFormMessage = @"Engine is not running (BYOC assets missing).";
        [self refreshLobbyUI];
        return;
    }
    mbaa_recomp::LobbyConfig cfg{};
    NSString* error = nil;
    if (![self buildLobbyConfig:&cfg requireCode:NO error:&error]) {
        _lobbyFormMessage = error;
        [self refreshLobbyUI];
        return;
    }
    cfg.is_private = (isPrivate == YES);
    _lobbyFormMessage = nil;
    if (!_engine->lobby_create_room(cfg)) {
        mbaa_recomp::LobbyStatus st = _engine->lobby_status();
        NSString* detail = LobbyNSString(st.last_error);
        _lobbyFormMessage = detail.length ? detail : @"Failed to connect to lobby server.";
    }
    [self refreshLobbyUI];
}

- (void)onLobbyCreatePrivateTapped {
    [self startCreateRoomPrivate:YES];
}

- (void)onLobbyCreatePublicTapped {
    [self startCreateRoomPrivate:NO];
}

- (void)onLobbyJoinCodeTapped {
    [self.view endEditing:YES];
    if (!_engine || !_engineStarted) {
        _lobbyFormMessage = @"Engine is not running (BYOC assets missing).";
        [self refreshLobbyUI];
        return;
    }
    mbaa_recomp::LobbyConfig cfg{};
    NSString* error = nil;
    if (![self buildLobbyConfig:&cfg requireCode:YES error:&error]) {
        _lobbyFormMessage = error;
        [self refreshLobbyUI];
        return;
    }
    cfg.is_private = true;
    _lobbyFormMessage = nil;
    if (!_engine->lobby_join_room(cfg)) {
        mbaa_recomp::LobbyStatus st = _engine->lobby_status();
        NSString* detail = LobbyNSString(st.last_error);
        _lobbyFormMessage = detail.length ? detail : @"Failed to join lobby room.";
    }
    [self refreshLobbyUI];
}

- (void)onLobbyRefreshPublicTapped {
    [self.view endEditing:YES];
    if (!_engine || !_engineStarted) {
        _lobbyFormMessage = @"Engine is not running (BYOC assets missing).";
        [self refreshLobbyUI];
        return;
    }
    mbaa_recomp::LobbyConfig cfg{};
    NSString* error = nil;
    if (![self buildLobbyConfig:&cfg requireCode:NO error:&error]) {
        _lobbyFormMessage = error;
        [self refreshLobbyUI];
        return;
    }
    _lobbyFormMessage = nil;
    if (!_engine->lobby_refresh_public_rooms(cfg.server_host, cfg.server_port)) {
        mbaa_recomp::LobbyStatus st = _engine->lobby_status();
        NSString* detail = LobbyNSString(st.last_error);
        _lobbyFormMessage = detail.length ? detail : @"Failed to refresh public rooms.";
    }
    [self refreshLobbyUI];
}

- (void)onPublicRoomRowTapped:(UIButton*)sender {
    if (sender.tag < 0 || (NSUInteger)sender.tag >= _publicRoomCodes.count) return;
    NSString* code = _publicRoomCodes[(NSUInteger)sender.tag];
    if (code.length == 0) return;
    _lobbyCodeField.text = code;
    [self onLobbyJoinCodeTapped];
}

- (void)onLobbyCopyCodeTapped {
    if (!_engine || !_engineStarted) return;
    mbaa_recomp::LobbyStatus st = _engine->lobby_status();
    NSString* code = LobbyNSString(st.room_code);
    if (code.length == 0) return;
    [UIPasteboard generalPasteboard].string = code;
    UIButtonConfiguration* cfg = _lobbyCopyCodeButton.configuration;
    cfg.title = @"Copied!";
    _lobbyCopyCodeButton.configuration = cfg;
    __weak GameViewController* weakSelf = self;
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.2 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        GameViewController* strongSelf = weakSelf;
        if (!strongSelf) return;
        UIButtonConfiguration* restore = strongSelf.lobbyCopyCodeButton.configuration;
        restore.title = @"Copy Code";
        strongSelf.lobbyCopyCodeButton.configuration = restore;
    });
}

- (void)onLobbyHostMatchTapped {
    [self.view endEditing:YES];
    if (!_engine || !_engineStarted) return;
    mbaa_recomp::LobbyStatus st = _engine->lobby_status();
    if (st.is_hosting || st.match_active ||
        st.state == mbaa_recomp::LobbyConnState::Challenging) {
        _engine->lobby_stop_hosting();
    } else {
        _lobbyFormMessage = nil;
        if (!_engine->lobby_host_match()) {
            mbaa_recomp::LobbyStatus after = _engine->lobby_status();
            NSString* detail = LobbyNSString(after.last_error);
            _lobbyFormMessage = detail.length ? detail : @"Failed to host match on UDP.";
        }
    }
    [self refreshLobbyUI];
}

- (void)onLobbyChallengeRowTapped:(UIButton*)sender {
    if (!_engine || !_engineStarted) return;
    if (sender.tag < 0 || (NSUInteger)sender.tag >= _roomPlayerTargets.count) return;
    NSDictionary<NSString*, NSString*>* info = _roomPlayerTargets[(NSUInteger)sender.tag];
    NSString* name = info[@"name"] ?: @"";
    NSString* addr = info[@"addr"] ?: @"";
    if (name.length == 0) return;
    _lobbyFormMessage = nil;
    if (!_engine->lobby_challenge_player(name.UTF8String, addr.UTF8String)) {
        mbaa_recomp::LobbyStatus st = _engine->lobby_status();
        NSString* detail = LobbyNSString(st.last_error);
        _lobbyFormMessage = detail.length ? detail : @"Failed to challenge player.";
    }
    [self refreshLobbyUI];
}

- (void)onLobbyLeaveRoomTapped {
    [self.view endEditing:YES];
    if (_engine && _engineStarted) {
        _engine->lobby_leave_room();
    }
    _lobbyFormMessage = nil;
    [self refreshLobbyUI];
}

- (void)startLobbyRefreshTimer {
    [_lobbyRefreshTimer invalidate];
    __weak GameViewController* weakSelf = self;
    NSTimer* timer = [NSTimer timerWithTimeInterval:0.20 repeats:YES block:^(NSTimer* t) {
        (void)t;
        [weakSelf refreshLobbyUI];
    }];
    timer.tolerance = 0.05;
    [[NSRunLoop mainRunLoop] addTimer:timer forMode:NSRunLoopCommonModes];
    _lobbyRefreshTimer = timer;
}

- (void)refreshLobbyUI {
    const BOOL engineUp = (_engine && _engineStarted);
    mbaa_recomp::LobbyStatus st;
    if (engineUp) {
        st = _engine->lobby_status();
    }
    [self updateLobbyHudWithStatus:st engineUp:engineUp];
    if (!_lobbyPanelView.hidden) {
        [self updateLobbyPanelWithStatus:st engineUp:engineUp];
    }
}

- (void)updateLobbyHudWithStatus:(const mbaa_recomp::LobbyStatus&)st engineUp:(BOOL)engineUp {
    if (!engineUp || st.state == mbaa_recomp::LobbyConnState::Disconnected) {
        _lobbyHudLabel.hidden = YES;
        return;
    }
    NSString* codeTag = st.room_code.empty()
                            ? @"Lobby"
                            : [NSString stringWithFormat:@"Lobby %@", LobbyNSString(st.room_code)];
    NSString* text = nil;
    if (st.in_match || st.match_connected) {
        text = [NSString stringWithFormat:@"%@ | %.0fms | D%d R%d",
                codeTag, st.ping_ms, st.delay_frames, st.max_rollback];
        if (st.desync_count != 0) {
            text = [text stringByAppendingFormat:@" | DS%u", (unsigned)st.desync_count];
        }
    } else if (st.is_hosting) {
        const uint16_t port = (st.local_match_port != 0u) ? st.local_match_port : mbaa_recomp::kCccasterLobbyMatchPort;
        text = [NSString stringWithFormat:@"%@ | Hosting :%u", codeTag, (unsigned)port];
    } else if (st.match_active) {
        text = [NSString stringWithFormat:@"%@ | Connecting UDP...", codeTag];
    } else if (st.in_room) {
        text = codeTag;
    } else if (st.state == mbaa_recomp::LobbyConnState::Connecting ||
               st.state == mbaa_recomp::LobbyConnState::CreatingRoom ||
               st.state == mbaa_recomp::LobbyConnState::JoiningRoom) {
        text = @"Lobby | Connecting...";
    } else if (st.state == mbaa_recomp::LobbyConnState::Error) {
        text = @"Lobby | Error";
    }

    if (!text) {
        _lobbyHudLabel.hidden = YES;
        return;
    }
    NSString* padded = [NSString stringWithFormat:@"  %@  ", text];
    if (![_lobbyHudLabel.text isEqualToString:padded]) {
        _lobbyHudLabel.text = padded;
    }
    _lobbyHudLabel.hidden = NO;
}

- (void)rebuildPublicRoomsList:(const mbaa_recomp::LobbyStatus&)st {
    NSMutableString* sig = [NSMutableString string];
    for (const auto& r : st.public_rooms) {
        [sig appendFormat:@"%@|%@;", LobbyNSString(r.code), LobbyNSString(r.label)];
    }
    if ([sig isEqualToString:_lastPublicRoomsSignature]) return;
    _lastPublicRoomsSignature = [sig copy];

    for (UIView* v in _lobbyPublicRoomsStack.arrangedSubviews) {
        [_lobbyPublicRoomsStack removeArrangedSubview:v];
        [v removeFromSuperview];
    }
    [_publicRoomCodes removeAllObjects];

    if (st.public_rooms.empty()) {
        UILabel* empty = [[UILabel alloc] init];
        empty.text = @"Tap 'Refresh / Tìm phòng' to load public rooms.";
        empty.font = [UIFont systemFontOfSize:11.0 weight:UIFontWeightRegular];
        empty.textColor = [UIColor colorWithWhite:1.0 alpha:0.45];
        [_lobbyPublicRoomsStack addArrangedSubview:empty];
        return;
    }

    for (const auto& r : st.public_rooms) {
        if (r.code.empty()) continue;
        NSInteger idx = (NSInteger)_publicRoomCodes.count;
        NSString* codeStr = LobbyNSString(r.code);
        [_publicRoomCodes addObject:codeStr];
        NSString* title = [NSString stringWithFormat:@"Join [%@]  %@", codeStr, LobbyNSString(r.label)];
        UIButton* btn = [self makeLobbyActionButtonWithTitle:title
                                                      color:[UIColor colorWithWhite:0.20 alpha:1.0]
                                                     action:@selector(onPublicRoomRowTapped:)];
        btn.contentHorizontalAlignment = UIControlContentHorizontalAlignmentLeading;
        btn.tag = idx;
        [_lobbyPublicRoomsStack addArrangedSubview:btn];
    }
}

- (void)rebuildPlayersList:(const mbaa_recomp::LobbyStatus&)st {
    NSMutableString* sig = [NSMutableString string];
    [sig appendFormat:@"self=%@|h=%d|c=%d|m=%d|st=%d|",
                      LobbyNSString(st.player_name),
                      st.is_hosting ? 1 : 0,
                      st.match_connected ? 1 : 0,
                      st.in_match ? 1 : 0,
                      (int)st.state];
    for (const auto& p : st.players) {
        [sig appendFormat:@"%@|%@|%@|%@|%d;",
                          LobbyNSString(p.name),
                          LobbyNSString(p.target_name),
                          LobbyNSString(p.addr_port),
                          LobbyNSString(p.status_label),
                          p.is_hosting ? 1 : 0];
    }
    if (_lastPlayersSignature && [sig isEqualToString:_lastPlayersSignature]) return;
    _lastPlayersSignature = [sig copy];

    for (UIView* v in _lobbyPlayersStack.arrangedSubviews) {
        [_lobbyPlayersStack removeArrangedSubview:v];
        [v removeFromSuperview];
    }
    [_roomPlayerTargets removeAllObjects];

    if (st.players.empty()) {
        UILabel* empty = [[UILabel alloc] init];
        empty.text = @"Waiting for players in room...";
        empty.font = [UIFont systemFontOfSize:11.5 weight:UIFontWeightRegular];
        empty.textColor = [UIColor colorWithWhite:1.0 alpha:0.5];
        [_lobbyPlayersStack addArrangedSubview:empty];
        return;
    }

    const BOOL busyForNewChal = st.is_hosting || st.in_match || st.match_connected ||
                                (st.state == mbaa_recomp::LobbyConnState::Challenging);

    for (const auto& p : st.players) {
        NSString* nameStr = LobbyNSString(p.name);
        NSString* targetStr = LobbyNSString(p.target_name.empty() ? p.name : p.target_name);
        NSString* addrStr = LobbyNSString(p.addr_port);
        NSString* statusStr = LobbyNSString(p.status_label.empty() ? "Waiting" : p.status_label);
        const BOOL isSelf = (!p.target_name.empty() && p.target_name == st.player_name) ||
                            (p.name == st.player_name);
        const BOOL canJoinHost = !isSelf && p.is_hosting && !st.in_match && !st.match_connected;
        const BOOL isWaitingPeer = !p.is_hosting && p.addr_port.empty();
        const BOOL canChallenge = canJoinHost || (!isSelf && !busyForNewChal && isWaitingPeer);

        UIView* row = [[UIView alloc] init];
        row.backgroundColor = [UIColor colorWithWhite:0.18 alpha:1.0];
        row.layer.cornerRadius = 8.0;

        UILabel* lbl = [[UILabel alloc] init];
        lbl.translatesAutoresizingMaskIntoConstraints = NO;
        lbl.font = [UIFont systemFontOfSize:12.5 weight:UIFontWeightMedium];
        lbl.textColor = [UIColor whiteColor];
        lbl.text = isSelf
            ? [NSString stringWithFormat:@"%@ (You)%@", nameStr, p.is_hosting ? @" [HOST]" : @""]
            : (p.is_hosting
                ? [NSString stringWithFormat:@"%@  [HOST]", nameStr]
                : [NSString stringWithFormat:@"%@  [%@]", nameStr, statusStr]);
        [row addSubview:lbl];

        if (canChallenge) {
            NSInteger idx = (NSInteger)_roomPlayerTargets.count;
            [_roomPlayerTargets addObject:@{ @"name" : targetStr, @"addr" : addrStr }];
            NSString* btnTitle = p.is_hosting ? @"Fight / Vào trận" : @"Challenge / Mời đấu";
            UIColor* btnColor = p.is_hosting
                ? [UIColor colorWithRed:0.16 green:0.58 blue:0.36 alpha:1.0]
                : [UIColor colorWithRed:0.18 green:0.46 blue:0.78 alpha:1.0];
            UIButton* fightBtn = [self makeLobbyActionButtonWithTitle:btnTitle
                                                               color:btnColor
                                                              action:@selector(onLobbyChallengeRowTapped:)];
            fightBtn.translatesAutoresizingMaskIntoConstraints = NO;
            fightBtn.tag = idx;
            [row addSubview:fightBtn];
            [NSLayoutConstraint activateConstraints:@[
                [lbl.leadingAnchor constraintEqualToAnchor:row.leadingAnchor constant:10.0],
                [lbl.centerYAnchor constraintEqualToAnchor:row.centerYAnchor],
                [fightBtn.trailingAnchor constraintEqualToAnchor:row.trailingAnchor constant:-6.0],
                [fightBtn.topAnchor constraintEqualToAnchor:row.topAnchor constant:4.0],
                [fightBtn.bottomAnchor constraintEqualToAnchor:row.bottomAnchor constant:-4.0],
                [lbl.trailingAnchor constraintLessThanOrEqualToAnchor:fightBtn.leadingAnchor constant:-8.0],
            ]];
        } else {
            [NSLayoutConstraint activateConstraints:@[
                [lbl.leadingAnchor constraintEqualToAnchor:row.leadingAnchor constant:10.0],
                [lbl.trailingAnchor constraintEqualToAnchor:row.trailingAnchor constant:-10.0],
                [lbl.topAnchor constraintEqualToAnchor:row.topAnchor constant:7.0],
                [lbl.bottomAnchor constraintEqualToAnchor:row.bottomAnchor constant:-7.0],
            ]];
        }
        [_lobbyPlayersStack addArrangedSubview:row];
    }
}

- (void)updateLobbyPanelWithStatus:(const mbaa_recomp::LobbyStatus&)st engineUp:(BOOL)engineUp {
    const BOOL inRoom = engineUp && st.in_room;
    const BOOL settingsEditable = !inRoom && !st.match_active;

    _lobbyNameField.enabled = settingsEditable;
    _lobbyServerField.enabled = settingsEditable;
    _lobbyDelayField.enabled = settingsEditable;
    _lobbyRollbackField.enabled = settingsEditable;

    _lobbyEntrySection.hidden = inRoom;
    _lobbyRoomSection.hidden = !inRoom;

    _lobbyCreatePrivateButton.enabled = engineUp;
    _lobbyCreatePublicButton.enabled = engineUp;
    _lobbyJoinCodeButton.enabled = engineUp;
    _lobbyRefreshPublicButton.enabled = engineUp;

    if (inRoom) {
        NSString* codeStr = st.room_code.empty() ? @"PUBLIC" : LobbyNSString(st.room_code);
        _lobbyRoomCodeLabel.text = [NSString stringWithFormat:@"ROOM: %@", codeStr];
        _lobbyCopyCodeButton.hidden = st.room_code.empty();

        UIButtonConfiguration* hostCfg = _lobbyHostMatchButton.configuration;
        if (st.is_hosting) {
            hostCfg.title = @"Stop Hosting / Hủy chờ";
            hostCfg.baseBackgroundColor = [UIColor colorWithRed:0.72 green:0.46 blue:0.12 alpha:1.0];
        } else if (st.state == mbaa_recomp::LobbyConnState::Challenging) {
            hostCfg.title = @"Cancel Challenge / Hủy lời mời";
            hostCfg.baseBackgroundColor = [UIColor colorWithRed:0.72 green:0.46 blue:0.12 alpha:1.0];
        } else if (st.match_active) {
            hostCfg.title = @"Cancel Match / Hủy kết nối";
            hostCfg.baseBackgroundColor = [UIColor colorWithRed:0.72 green:0.46 blue:0.12 alpha:1.0];
        } else {
            const uint16_t port = (st.local_match_port != 0u) ? st.local_match_port : mbaa_recomp::kCccasterLobbyMatchPort;
            hostCfg.title = [NSString stringWithFormat:@"Host Match (:%u) / Chờ đối thủ", (unsigned)port];
            hostCfg.baseBackgroundColor = [UIColor colorWithRed:0.18 green:0.55 blue:0.92 alpha:1.0];
        }
        _lobbyHostMatchButton.configuration = hostCfg;
        _lobbyHostMatchButton.enabled = !st.in_match;

        [self rebuildPlayersList:st];
    } else {
        [self rebuildPublicRoomsList:st];
    }

    NSMutableString* text = [NSMutableString string];
    if (!engineUp) {
        [text appendString:@"State: Engine not running"];
    } else {
        NSString* opp = st.opponent_name.empty() ? @"-" : LobbyNSString(st.opponent_name);
        if (!st.opponent_addr.empty()) {
            opp = [NSString stringWithFormat:@"%@ (%@)", opp, LobbyNSString(st.opponent_addr)];
        }
        [text appendFormat:@"State: %@\n", LobbyStateName(st)];
        if (st.match_active || st.match_connected || st.in_match) {
            [text appendFormat:@"Opponent: %@\n", opp];
            if (st.match_connected) {
                [text appendFormat:@"Ping: %.0f ms (one-way %.1f ms) | D%d R%d\n",
                                   st.ping_ms, st.one_way_ms, st.delay_frames, st.max_rollback];
            } else {
                [text appendFormat:@"Delay: %d  Rollback: %d\n", st.delay_frames, st.max_rollback];
            }
            [text appendFormat:@"Frame: %u  Rollbacks: %u  Desyncs: %u", (unsigned)st.current_frame,
                               (unsigned)st.rollback_count, (unsigned)st.desync_count];
            if (st.match_connected && !st.in_match) {
                [text appendString:@"\nReady! Close -> Resume -> VS Mode"];
            }
        }
        if (!st.last_error.empty()) {
            [text appendFormat:@"%sError: %@", text.length ? "\n" : "", LobbyNSString(st.last_error)];
        }
    }
    if (_lobbyFormMessage.length) {
        [text appendFormat:@"%s! %@", text.length ? "\n" : "", _lobbyFormMessage];
    }
    if (![_lobbyStatusTextView.text isEqualToString:text]) {
        _lobbyStatusTextView.text = text;
    }
}

#pragma mark - RuntimeEngine & MTKViewDelegate

- (void)bootRuntimeEngineIfNeeded {
    if (_engineStarted) {
        self.metalView.paused = (_pausedBySystem || _pausedByUser);
        return;
    }

    CAMetalLayer* metalLayer = nil;
    if ([_metalView.layer isKindOfClass:[CAMetalLayer class]]) {
        metalLayer = (CAMetalLayer*)_metalView.layer;
    }

    CGSize drawableSize = _metalView.drawableSize;
    int width = (int)(drawableSize.width > 0 ? drawableSize.width : self.view.bounds.size.width * [UIScreen mainScreen].scale);
    int height = (int)(drawableSize.height > 0 ? drawableSize.height : self.view.bounds.size.height * [UIScreen mainScreen].scale);

    _engine = std::make_unique<mbaa_recomp::RuntimeEngine>();
    std::string assetsUtf8 = _resolvedAssetsDir ? _resolvedAssetsDir.UTF8String : "";

    if (!_engine->init(assetsUtf8, (__bridge void*)metalLayer, width, height)) {
        std::string errMsg = _engine->last_error();
        _assetsReady = NO;
        _onboardingView.hidden = NO;
        _touchOverlay.hidden = YES;
        _onboardingStatusLabel.text = [NSString stringWithFormat:
            @"Lỗi khởi tạo RuntimeEngine / Failed to initialize RuntimeEngine from:\n%@\n\nDetail: %s",
            _resolvedAssetsDir,
            errMsg.empty() ? "unknown error" : errMsg.c_str()];
        _engine.reset();
        return;
    }

    _engineStarted = YES;
    _metalView.paused = (_pausedBySystem || _pausedByUser);
    [self startLobbyRefreshTimer];
    [self updateViewportAndOverlayLayout];
}

- (void)mtkView:(MTKView*)view drawableSizeWillChange:(CGSize)size {
    (void)view;
    if (_engine && _engineStarted && size.width >= 1.0 && size.height >= 1.0) {
        _engine->resize_drawable((int)size.width, (int)size.height);
    }
    [self updateViewportAndOverlayLayout];
}

- (void)drawInMTKView:(MTKView*)view {
    (void)view;
    if (!_assetsReady || !_engineStarted || !_engine || _pausedBySystem || _pausedByUser) {
        return;
    }
    _engine->step_frame();
}

#pragma mark - TouchOverlayViewDelegate

- (void)touchOverlayView:(TouchOverlayView*)overlay didUpdatePadState:(MBAAVirtualPadState)state {
    (void)overlay;
    if (!_engine || !_engineStarted) {
        return;
    }
    static_assert(MBAAVirtualButtonUp    == mbaa_recomp::kTouchUp,    "TouchButton Up mismatch");
    static_assert(MBAAVirtualButtonDown  == mbaa_recomp::kTouchDown,  "TouchButton Down mismatch");
    static_assert(MBAAVirtualButtonLeft  == mbaa_recomp::kTouchLeft,  "TouchButton Left mismatch");
    static_assert(MBAAVirtualButtonRight == mbaa_recomp::kTouchRight, "TouchButton Right mismatch");
    static_assert(MBAAVirtualButtonA     == mbaa_recomp::kTouchA,     "TouchButton A mismatch");
    static_assert(MBAAVirtualButtonB     == mbaa_recomp::kTouchB,     "TouchButton B mismatch");
    static_assert(MBAAVirtualButtonC     == mbaa_recomp::kTouchC,     "TouchButton C mismatch");
    static_assert(MBAAVirtualButtonD     == mbaa_recomp::kTouchD,     "TouchButton D mismatch");
    static_assert(MBAAVirtualButtonE     == mbaa_recomp::kTouchE,     "TouchButton E mismatch");
    static_assert(MBAAVirtualButtonStart == mbaa_recomp::kTouchStart, "TouchButton Start mismatch");
    static_assert(MBAAVirtualButtonCoin  == mbaa_recomp::kTouchCoin,  "TouchButton Coin mismatch");
    static_assert(MBAAVirtualButtonFN1   == mbaa_recomp::kTouchFN1,   "TouchButton FN1 mismatch");
    static_assert(MBAAVirtualButtonFN2   == mbaa_recomp::kTouchFN2,   "TouchButton FN2 mismatch");
    static_assert(MBAAVirtualButtonPause == mbaa_recomp::kTouchPause, "TouchButton Pause mismatch");
    static_assert(MBAAVirtualButtonDash  == mbaa_recomp::kTouchDash,  "TouchButton Dash mismatch");
    static_assert(MBAAVirtualButtonHeat  == mbaa_recomp::kTouchHeat,  "TouchButton Heat mismatch");

    mbaa_recomp::TouchInputState touchState{};
    touchState.buttons   = state.buttons;
    touchState.stick_x   = state.dpadX;
    touchState.stick_y   = state.dpadY;
    touchState.any_touch = (state.buttons != 0) || (state.dpadX != 0.0f) || (state.dpadY != 0.0f);
    _engine->set_touch_state(touchState);
}

- (void)touchOverlayViewDidTogglePause:(TouchOverlayView*)overlay {
    (void)overlay;
    _pausedByUser = !_pausedByUser;
    if (_pausedByUser) {
        [self refreshPauseDebugSummary];
    }
    _pauseOverlayView.hidden = !_pausedByUser;
    self.metalView.paused = (_pausedBySystem || _pausedByUser || !_assetsReady);
}

@end
