// SPDX-License-Identifier: GPL-3.0-only
// Respring.m - restarts SpringBoard from a sandboxed app with the WebKit "NeoSpring" technique: respring.html builds
// a stack of blurred 3D layers that the render server cannot composite.
// Objective-C port of GestaltX's NeoSpringView.swift (https://github.com/huami1314/GestaltX, GPL-3.0), which was
// adapted from Nouvborne/Ketamine (GPL-3.0). Original WebKit technique: neonmodder123; Swift implementation: skadz108;
// NeoSpring project: https://github.com/rooootdev/neospring. The page itself is respring.html (unchanged).
#import <UIKit/UIKit.h>
#import <WebKit/WebKit.h>
#import <QuartzCore/QuartzCore.h>

@interface RespringViewController : UIViewController <WKNavigationDelegate>
@property (nonatomic, strong) WKWebView *web;
@property (nonatomic, strong) UILabel *label;
@property (nonatomic, assign) BOOL loaded, requested, stopped;
@end

@implementation RespringViewController
- (void)viewDidLoad {
    [super viewDidLoad];
    self.view.backgroundColor = UIColor.blackColor;
    WKWebViewConfiguration *cfg = [WKWebViewConfiguration new];
    cfg.defaultWebpagePreferences.allowsContentJavaScript = YES;
    cfg.websiteDataStore = WKWebsiteDataStore.nonPersistentDataStore;
    self.web = [[WKWebView alloc] initWithFrame:self.view.bounds configuration:cfg];
    self.web.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;
    self.web.opaque = NO; self.web.backgroundColor = UIColor.blackColor; self.web.scrollView.backgroundColor = UIColor.blackColor;
    self.web.scrollView.scrollEnabled = NO; self.web.userInteractionEnabled = NO; self.web.navigationDelegate = self;
    [self.view addSubview:self.web];

    self.label = [UILabel new]; self.label.numberOfLines = 0; self.label.textAlignment = NSTextAlignmentCenter; self.label.textColor = UIColor.whiteColor;
    self.label.text = @"Refreshing SpringBoard…\nThe device may briefly return to the Lock Screen.";
    UIButton *cancel = [UIButton buttonWithType:UIButtonTypeSystem]; [cancel setTitle:@"Cancel" forState:UIControlStateNormal]; cancel.tintColor = UIColor.whiteColor;
    [cancel addTarget:self action:@selector(cancel) forControlEvents:UIControlEventTouchUpInside];
    UIStackView *st = [[UIStackView alloc] initWithArrangedSubviews:@[self.label, cancel]]; st.axis = UILayoutConstraintAxisVertical; st.spacing = 18;
    st.translatesAutoresizingMaskIntoConstraints = NO; [self.view addSubview:st];
    [NSLayoutConstraint activateConstraints:@[[st.centerXAnchor constraintEqualToAnchor:self.view.centerXAnchor], [st.centerYAnchor constraintEqualToAnchor:self.view.centerYAnchor],
        [st.widthAnchor constraintLessThanOrEqualToAnchor:self.view.widthAnchor constant:-64]]];

    NSString *html = [NSString stringWithContentsOfURL:[NSBundle.mainBundle URLForResource:@"respring" withExtension:@"html"] encoding:NSUTF8StringEncoding error:nil];
    if (!html) { self.label.text = @"respring.html is missing from the app bundle."; return; }
    [self.web loadHTMLString:html baseURL:nil];
    __weak typeof(self) ws = self;      // no SpringBoard restart within 20 s: this OS build does not react to the technique
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(20 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{ if (ws && !ws.stopped) { [ws stop]; ws.label.text = @"Respring did not finish.\nThis OS build may not support the technique."; } });
}
- (void)viewDidLayoutSubviews { [super viewDidLayoutSubviews]; [self startIfReady]; }
- (void)webView:(WKWebView *)webView didFinishNavigation:(WKNavigation *)navigation { self.loaded = YES; [self startIfReady]; }
// start only once the page is loaded and the web view is on screen with a real size
- (void)startIfReady {
    if (!self.loaded || self.requested || self.stopped || !self.web.window || self.web.bounds.size.width <= 0 || self.web.bounds.size.height <= 0) return;
    self.requested = YES;
    dispatch_async(dispatch_get_main_queue(), ^{
        if (self.stopped || !self.web.window) return;
        [self.web setNeedsLayout]; [self.web layoutIfNeeded]; [CATransaction flush];
        [self.web evaluateJavaScript:@"window.startNeoSpring()" completionHandler:^(id r, NSError *e) { if (e && !self.stopped) self.label.text = @"Respring could not start."; }];
    });
}
- (void)stop { if (self.stopped) return; self.stopped = YES; [self.web evaluateJavaScript:@"window.stopNeoSpring && window.stopNeoSpring()" completionHandler:nil]; [self.web loadHTMLString:@"" baseURL:nil]; }
- (void)cancel { [self stop]; [self dismissViewControllerAnimated:YES completion:nil]; }
- (void)webViewWebContentProcessDidTerminate:(WKWebView *)webView { if (!self.stopped) self.label.text = @"The web content process ended before SpringBoard restarted."; }
@end

void respring_present(UIViewController *host) {
    RespringViewController *vc = [RespringViewController new]; vc.modalPresentationStyle = UIModalPresentationFullScreen;
    [host presentViewController:vc animated:YES completion:nil];
}
