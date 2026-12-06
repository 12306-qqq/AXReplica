//
//  AppDelegate.m
//

#import "AppDelegate.h"
#import "ESPController.h"
#import "ESPTypes.h"

@interface RootViewController : UIViewController
@property (nonatomic, strong) UITextView   *logView;
@property (nonatomic, strong) UIButton     *startButton;
@property (nonatomic, strong) UILabel      *statusLabel;
@property (nonatomic, strong) UISwitch     *boxSwitch;
@property (nonatomic, strong) UISwitch     *lineSwitch;
@property (nonatomic, strong) UISlider     *distSlider;
@property (nonatomic, strong) NSTimer      *uiTimer;
@end

@implementation RootViewController

- (void)viewDidLoad
{
    [super viewDidLoad];
    self.view.backgroundColor = [UIColor colorWithWhite:0.08 alpha:1.0];
    self.title = @"AXReplica";

    CGFloat W = self.view.bounds.size.width;
    CGFloat y = 100;

    // 标题
    UILabel *title = [[UILabel alloc] initWithFrame:CGRectMake(20, y, W-40, 32)];
    title.text = @"AXReplica  ·  ESP";
    title.font = [UIFont boldSystemFontOfSize:26];
    title.textColor = [UIColor whiteColor];
    [self.view addSubview:title];
    y += 44;

    // 状态
    _statusLabel = [[UILabel alloc] initWithFrame:CGRectMake(20, y, W-40, 24)];
    _statusLabel.text = @"状态：未启动";
    _statusLabel.font = [UIFont systemFontOfSize:14];
    _statusLabel.textColor = [UIColor colorWithWhite:0.7 alpha:1];
    [self.view addSubview:_statusLabel];
    y += 36;

    // 启动按钮
    _startButton = [UIButton buttonWithType:UIButtonTypeSystem];
    _startButton.frame = CGRectMake(20, y, W-40, 48);
    [_startButton setTitle:@"启动透视" forState:UIControlStateNormal];
    _startButton.titleLabel.font = [UIFont boldSystemFontOfSize:18];
    _startButton.backgroundColor = [UIColor colorWithRed:0.2 green:0.6 blue:1 alpha:1];
    [_startButton setTitleColor:[UIColor whiteColor] forState:UIControlStateNormal];
    _startButton.layer.cornerRadius = 10;
    [_startButton addTarget:self action:@selector(onStartTapped)
           forControlEvents:UIControlEventTouchUpInside];
    [self.view addSubview:_startButton];
    y += 62;

    // 开关
    UILabel *boxLbl = [[UILabel alloc] initWithFrame:CGRectMake(20, y, 100, 32)];
    boxLbl.text = @"方框"; boxLbl.textColor = [UIColor whiteColor];
    [self.view addSubview:boxLbl];
    _boxSwitch = [[UISwitch alloc] initWithFrame:CGRectMake(130, y, 0, 0)];
    _boxSwitch.on = YES;
    [_boxSwitch addTarget:self action:@selector(onStyleChanged) forControlEvents:UIControlEventValueChanged];
    [self.view addSubview:_boxSwitch];

    UILabel *lineLbl = [[UILabel alloc] initWithFrame:CGRectMake(200, y, 60, 32)];
    lineLbl.text = @"射线"; lineLbl.textColor = [UIColor whiteColor];
    [self.view addSubview:lineLbl];
    _lineSwitch = [[UISwitch alloc] initWithFrame:CGRectMake(260, y, 0, 0)];
    _lineSwitch.on = YES;
    [_lineSwitch addTarget:self action:@selector(onStyleChanged) forControlEvents:UIControlEventValueChanged];
    [self.view addSubview:_lineSwitch];
    y += 48;

    // 距离滑块
    UILabel *distLbl = [[UILabel alloc] initWithFrame:CGRectMake(20, y, 120, 32)];
    distLbl.text = @"最大距离 45m"; distLbl.textColor = [UIColor whiteColor];
    distLbl.tag = 9001;
    distLbl.font = [UIFont systemFontOfSize:14];
    [self.view addSubview:distLbl];
    _distSlider = [[UISlider alloc] initWithFrame:CGRectMake(150, y, W-170, 32)];
    _distSlider.minimumValue = 10;
    _distSlider.maximumValue = 120;
    _distSlider.value = 45;
    [_distSlider addTarget:self action:@selector(onStyleChanged) forControlEvents:UIControlEventValueChanged];
    [self.view addSubview:_distSlider];
    y += 44;

    // 日志
    _logView = [[UITextView alloc] initWithFrame:CGRectMake(20, y, W-40, self.view.bounds.size.height - y - 40)];
    _logView.backgroundColor = [UIColor colorWithWhite:0 alpha:0.5];
    _logView.textColor = [UIColor colorWithRed:0.5 green:1 blue:0.5 alpha:1];
    _logView.font = [UIFont fontWithName:@"Menlo" size:11] ?: [UIFont systemFontOfSize:11];
    _logView.editable = NO;
    _logView.layer.cornerRadius = 8;
    _logView.text = @"就绪。\n\n使用前请确认：\n1. 已开启开发者模式\n2. kernelcache 已放入沙盒\n3. 王者荣耀已在前台运行\n";
    [self.view addSubview:_logView];

    // 日志回调
    __weak typeof(self) weakSelf = self;
    [ESPController shared].logHandler = ^(NSString *line) {
        dispatch_async(dispatch_get_main_queue(), ^{
            weakSelf.logView.text = [weakSelf.logView.text stringByAppendingFormat:@"\n%@", line];
            NSRange r = NSMakeRange(weakSelf.logView.text.length - 1, 1);
            [weakSelf.logView scrollRangeToVisible:r];
        });
    };

    // 状态刷新
    _uiTimer = [NSTimer scheduledTimerWithTimeInterval:0.5 target:self
                                              selector:@selector(onUITick)
                                              userInfo:nil repeats:YES];
}

- (void)onUITick
{
    ESPController *c = [ESPController shared];
    _statusLabel.text = [NSString stringWithFormat:@"状态：%@  ·  实体 %ld  ·  %.0f FPS",
                         c.statusText, (long)c.entityCount, c.fps];

    BOOL running = (c.state == ESPControllerStateRunning);
    [_startButton setTitle:(running ? @"停止透视" : @"启动透视") forState:UIControlStateNormal];
    _startButton.backgroundColor = running
        ? [UIColor colorWithRed:0.8 green:0.25 blue:0.25 alpha:1]
        : [UIColor colorWithRed:0.2 green:0.6 blue:1 alpha:1];
}

- (void)onStartTapped
{
    ESPController *c = [ESPController shared];
    if (c.state == ESPControllerStateRunning) {
        [c stop];
        return;
    }

    // kernelcache 路径：优先沙盒 Documents，其次 Bundle
    NSString *kc = [self locateKernelcache];
    if (!kc) {
        UIAlertController *a = [UIAlertController
            alertControllerWithTitle:@"缺少 kernelcache"
                             message:@"请把 kernelcache 文件放到 App 的 Documents 目录，\n或者打包进 App Bundle（Resources/kernelcache）。"
                      preferredStyle:UIAlertControllerStyleAlert];
        [a addAction:[UIAlertAction actionWithTitle:@"知道了" style:UIAlertActionStyleDefault handler:nil]];
        [self presentViewController:a animated:YES completion:nil];
        return;
    }

    [self appendLog:[NSString stringWithFormat:@"kernelcache: %@", kc]];
    [self onStyleChanged];

    // 后台线程启动（exploit 会阻塞几秒）
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        [[ESPController shared] startWithKernelcache:kc gameProcessName:@"smoba"];
    });
}

- (NSString *)locateKernelcache
{
    // 1. Documents
    NSString *docs = [NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES) firstObject];
    NSFileManager *fm = [NSFileManager defaultManager];
    for (NSString *name in [fm contentsOfDirectoryAtPath:docs error:nil]) {
        if ([name hasPrefix:@"kernelcache"]) {
            return [docs stringByAppendingPathComponent:name];
        }
    }
    // 2. Bundle
    NSString *bundled = [[NSBundle mainBundle] pathForResource:@"kernelcache" ofType:nil];
    if (bundled) return bundled;

    return nil;
}

- (void)onStyleChanged
{
    ESPStyle s = [ESPController shared].style;
    s.boxEnabled   = _boxSwitch.on;
    s.lineEnabled  = _lineSwitch.on;
    s.maxDistance  = _distSlider.value;
    [ESPController shared].style = s;

    UILabel *lbl = [self.view viewWithTag:9001];
    lbl.text = [NSString stringWithFormat:@"最大距离 %.0fm", _distSlider.value];
}

- (void)appendLog:(NSString *)s
{
    _logView.text = [_logView.text stringByAppendingFormat:@"\n%@", s];
}

@end

// ══════════════════════════════════════════════════════

@implementation AppDelegate

- (BOOL)application:(UIApplication *)application
didFinishLaunchingWithOptions:(NSDictionary *)launchOptions
{
    self.window = [[UIWindow alloc] initWithFrame:[UIScreen mainScreen].bounds];
    RootViewController *vc = [[RootViewController alloc] init];
    UINavigationController *nav = [[UINavigationController alloc] initWithRootViewController:vc];
    nav.navigationBar.barStyle = UIBarStyleBlack;
    self.window.rootViewController = nav;
    [self.window makeKeyAndVisible];
    return YES;
}

@end
