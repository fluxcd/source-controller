/*
Copyright 2020 The Flux authors

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package main

import (
	"context"
	"crypto/tls"
	"fmt"
	"os"
	"path/filepath"
	"time"

	flag "github.com/spf13/pflag"
	"github.com/spiffe/go-spiffe/v2/workloadapi"
	"helm.sh/helm/v4/pkg/getter"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/runtime"
	utilruntime "k8s.io/apimachinery/pkg/util/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	_ "k8s.io/client-go/plugin/pkg/client/auth/gcp"
	ctrl "sigs.k8s.io/controller-runtime"
	ctrlcache "sigs.k8s.io/controller-runtime/pkg/cache"
	ctrlclient "sigs.k8s.io/controller-runtime/pkg/client"
	ctrlcfg "sigs.k8s.io/controller-runtime/pkg/config"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"

	artcfg "github.com/fluxcd/pkg/artifact/config"
	artdigest "github.com/fluxcd/pkg/artifact/digest"
	artsrv "github.com/fluxcd/pkg/artifact/server"
	artstore "github.com/fluxcd/pkg/artifact/storage"
	"github.com/fluxcd/pkg/auth"
	pkgcache "github.com/fluxcd/pkg/cache"
	"github.com/fluxcd/pkg/git"
	"github.com/fluxcd/pkg/runtime/client"
	helper "github.com/fluxcd/pkg/runtime/controller"
	"github.com/fluxcd/pkg/runtime/events"
	feathelper "github.com/fluxcd/pkg/runtime/features"
	"github.com/fluxcd/pkg/runtime/jitter"
	"github.com/fluxcd/pkg/runtime/leaderelection"
	"github.com/fluxcd/pkg/runtime/logger"
	"github.com/fluxcd/pkg/runtime/metrics"
	"github.com/fluxcd/pkg/runtime/pprof"
	"github.com/fluxcd/pkg/runtime/probes"
	"github.com/fluxcd/pkg/spiffe"
	"github.com/spiffe/go-spiffe/v2/exp/brokerapi"

	sourcev1 "github.com/fluxcd/source-controller/api/v1"

	// +kubebuilder:scaffold:imports

	"github.com/fluxcd/source-controller/internal/cache"
	"github.com/fluxcd/source-controller/internal/controller"
	"github.com/fluxcd/source-controller/internal/features"
	"github.com/fluxcd/source-controller/internal/helm"
	scosign "github.com/fluxcd/source-controller/internal/oci/cosign"
	"github.com/fluxcd/source-controller/internal/util"
)

const controllerName = "source-controller"

var (
	scheme   = runtime.NewScheme()
	setupLog = ctrl.Log.WithName("setup")
	getters  = getter.Providers{
		getter.Provider{
			Schemes: []string{"http", "https"},
			New:     getter.NewHTTPGetter,
		},
		getter.Provider{
			Schemes: []string{"oci"},
			New:     getter.NewOCIGetter,
		},
	}
)

func init() {
	utilruntime.Must(clientgoscheme.AddToScheme(scheme))

	utilruntime.Must(sourcev1.AddToScheme(scheme))
	// +kubebuilder:scaffold:scheme
}

func main() {
	controller.ConfigureGitHTTPTransport()

	const (
		tokenCacheDefaultMaxSize = 100
	)

	var (
		metricsAddr               string
		eventsAddr                string
		healthAddr                string
		concurrent                int
		requeueDependency         time.Duration
		helmIndexLimit            int64
		helmChartLimit            int64
		helmChartFileLimit        int64
		artifactOptions           artcfg.Options
		clientOptions             client.Options
		logOptions                logger.Options
		leaderElectionOptions     leaderelection.Options
		rateLimiterOptions        helper.RateLimiterOptions
		featureGates              feathelper.FeatureGates
		watchOptions              helper.WatchOptions
		intervalJitterOptions     jitter.IntervalOptions
		helmCacheMaxSize          int
		helmCacheTTL              string
		helmCachePurgeInterval    string
		tokenCacheOptions         pkgcache.TokenFlags
		defaultServiceAccount     string
		authorizedArtifactClients []string
		authorizedEventServers    []string
		spiffeBrokerEndpoint      string
		spiffeBrokerIDs           []string
	)

	flag.StringVar(&metricsAddr, "metrics-addr", envOrDefault("METRICS_ADDR", ":8080"),
		"The address the metric endpoint binds to.")
	flag.StringVar(&eventsAddr, "events-addr", envOrDefault("EVENTS_ADDR", ""),
		"The address of the events receiver.")
	flag.StringVar(&healthAddr, "health-addr", ":9440", "The address the health endpoint binds to.")
	flag.IntVar(&concurrent, "concurrent", 2, "The number of concurrent reconciles per controller.")
	flag.Int64Var(&helmIndexLimit, "helm-index-max-size", helm.MaxIndexSize,
		"The max allowed size in bytes of a Helm repository index file.")
	flag.Int64Var(&helmChartLimit, "helm-chart-max-size", helm.MaxChartSize,
		"The max allowed size in bytes of a Helm chart file.")
	flag.Int64Var(&helmChartFileLimit, "helm-chart-file-max-size", helm.MaxChartFileSize,
		"The max allowed size in bytes of a file in a Helm chart.")
	flag.DurationVar(&requeueDependency, "requeue-dependency", 30*time.Second,
		"The interval at which failing dependencies are reevaluated.")
	flag.IntVar(&helmCacheMaxSize, "helm-cache-max-size", 0,
		"The maximum size of the cache in number of indexes.")
	flag.StringVar(&helmCacheTTL, "helm-cache-ttl", "15m",
		"The TTL of an index in the cache. Valid time units are ns, us (or µs), ms, s, m, h.")
	flag.StringVar(&helmCachePurgeInterval, "helm-cache-purge-interval", "1m",
		"The interval at which the cache is purged. Valid time units are ns, us (or µs), ms, s, m, h.")
	flag.StringSliceVar(&git.KexAlgos, "ssh-kex-algos", []string{},
		"The list of key exchange algorithms to use for ssh connections, arranged from most preferred to the least.")
	flag.StringSliceVar(&git.HostKeyAlgos, "ssh-hostkey-algos", []string{},
		"The list of hostkey algorithms to use for ssh connections, arranged from most preferred to the least.")
	flag.StringVar(&defaultServiceAccount, auth.ControllerFlagDefaultServiceAccount,
		"", "Default service account to use for workload identity when not specified in resources.")
	flag.StringArrayVar(&authorizedArtifactClients, spiffe.ControllerFlagAuthorizedArtifactClientSPIFFEID, nil,
		"SPIFFE ID authorized to fetch artifacts from the artifact server. Can be repeated.")
	flag.StringArrayVar(&authorizedEventServers, spiffe.ControllerFlagAuthorizedEventServerSPIFFEID, nil,
		"SPIFFE ID of an event server authorized to receive events. Can be repeated.")
	flag.StringVar(&spiffeBrokerEndpoint, spiffe.ControllerFlagSPIFFEBrokerEndpoint, "",
		"The gRPC URL of the SPIFFE Broker endpoint.")
	flag.StringArrayVar(&spiffeBrokerIDs, spiffe.ControllerFlagSPIFFEBrokerID, nil,
		"SPIFFE ID of the SPIFFE Broker endpoint. Can be repeated.")

	artifactOptions.BindFlags(flag.CommandLine)
	clientOptions.BindFlags(flag.CommandLine)
	logOptions.BindFlags(flag.CommandLine)
	leaderElectionOptions.BindFlags(flag.CommandLine)
	rateLimiterOptions.BindFlags(flag.CommandLine)
	featureGates.BindFlags(flag.CommandLine)
	watchOptions.BindFlags(flag.CommandLine)
	intervalJitterOptions.BindFlags(flag.CommandLine)
	tokenCacheOptions.BindFlags(flag.CommandLine, tokenCacheDefaultMaxSize)

	flag.Parse()

	logger.SetLogger(logger.NewLogger(logOptions))

	staleTempDirs := setupTempRoot()

	ctx := ctrl.SetupSignalHandler()

	if err := featureGates.WithLogger(setupLog).SupportedFeatures(features.FeatureGates()); err != nil {
		setupLog.Error(err, "unable to load feature gates")
		os.Exit(1)
	}

	if err := intervalJitterOptions.SetGlobalJitter(nil); err != nil {
		setupLog.Error(err, "unable to set global jitter")
		os.Exit(1)
	}

	CosignVerifierFactory := scosign.NewCosignVerifierFactory()

	mgr := mustSetupManager(metricsAddr, healthAddr, concurrent, watchOptions, clientOptions, leaderElectionOptions)

	probes.SetupChecks(mgr, setupLog)
	if err := mgr.AddReadyzCheck("leader-election", probes.LeaderElectedReadyz(mgr.Elected())); err != nil {
		setupLog.Error(err, "unable to create leader election readiness check")
		os.Exit(1)
	}

	metrics := helper.NewMetrics(mgr, metrics.MustMakeRecorder(), sourcev1.SourceFinalizer)
	cacheRecorder := cache.MustMakeMetrics()

	var eventTLSConfig *tls.Config
	var spiffeBroker *brokerapi.Client
	if len(authorizedArtifactClients) > 0 || len(authorizedEventServers) > 0 ||
		os.Getenv(brokerapi.SocketEnv) != "" || spiffeBrokerEndpoint != "" || len(spiffeBrokerIDs) > 0 {
		source, err := workloadapi.NewX509Source(ctx)
		if err != nil {
			setupLog.Error(err, "unable to create SPIFFE X.509 source")
			os.Exit(1)
		}
		defer func() {
			if err := source.Close(); err != nil {
				setupLog.Error(err, "unable to close SPIFFE X.509 source")
			}
		}()

		if len(authorizedArtifactClients) > 0 {
			artifactTLSConfig, err := spiffe.BuildTLSConfig(source, authorizedArtifactClients...)
			if err != nil {
				setupLog.Error(err, "unable to configure SPIFFE mTLS for the artifact server")
				os.Exit(1)
			}
			setupLog.Info("artifact server will use inter-controller mTLS via SPIFFE", "spiffeIDs", authorizedArtifactClients)
			artifactOptions.TLSConfig = artifactTLSConfig
		}

		if len(authorizedEventServers) > 0 {
			eventTLSConfig, err = spiffe.BuildTLSConfig(source, authorizedEventServers...)
			if err != nil {
				setupLog.Error(err, "unable to configure SPIFFE mTLS for the event server")
				os.Exit(1)
			}
			setupLog.Info("event server will use inter-controller mTLS via SPIFFE", "spiffeIDs", authorizedEventServers)
		}

		if os.Getenv(brokerapi.SocketEnv) != "" || spiffeBrokerEndpoint != "" || len(spiffeBrokerIDs) > 0 {
			var opts []brokerapi.ClientOption
			if spiffeBrokerEndpoint != "" {
				opts = append(opts, brokerapi.WithAddr(spiffeBrokerEndpoint))
			}
			spiffeBroker, err = spiffe.NewBrokerAPIClient(ctx, spiffeBrokerIDs, source, opts...)
			if err != nil {
				setupLog.Error(err, "unable to create SPIFFE Broker client")
				os.Exit(1)
			}
			defer func() {
				if err := spiffeBroker.Close(); err != nil {
					setupLog.Error(err, "unable to close SPIFFE Broker client")
				}
			}()
			setupLog.Info("SPIFFE Broker API",
				"endpoint", spiffeBrokerEndpoint, "spiffeIDs", spiffeBrokerIDs)
		}
	}

	eventRecorderOpts := []events.RecorderOption{events.WithManager(mgr)}
	if eventTLSConfig != nil {
		eventRecorderOpts = append(eventRecorderOpts, events.WithTLSConfig(eventTLSConfig))
	}
	eventRecorder, err := events.NewRecorder(ctrl.Log, eventsAddr, controllerName, eventRecorderOpts...)
	if err != nil {
		setupLog.Error(err, "unable to create event recorder")
		os.Exit(1)
	}

	algo, err := artdigest.AlgorithmForName(artifactOptions.ArtifactDigestAlgo)
	if err != nil {
		setupLog.Error(err, "unable to configure canonical digest algorithm")
		os.Exit(1)
	}
	artdigest.Canonical = algo

	storage, err := artstore.New(&artifactOptions)
	if err != nil {
		setupLog.Error(err, "unable to configure artifact storage")
		os.Exit(1)
	}

	mustSetupHelmLimits(helmIndexLimit, helmChartLimit, helmChartFileLimit)
	helmIndexCache, helmIndexCacheItemTTL := mustInitHelmCache(helmCacheMaxSize, helmCacheTTL, helmCachePurgeInterval)

	var tokenCache *pkgcache.TokenCache
	if tokenCacheOptions.MaxSize > 0 {
		var err error
		tokenCache, err = pkgcache.NewTokenCache(tokenCacheOptions.MaxSize,
			pkgcache.WithMaxDuration(tokenCacheOptions.MaxDuration),
			pkgcache.WithMetricsRegisterer(ctrlmetrics.Registry),
			pkgcache.WithMetricsPrefix("gotk_token_"))
		if err != nil {
			setupLog.Error(err, "unable to create token cache")
			os.Exit(1)
		}
	}

	if err := (&controller.GitRepositoryReconciler{
		Client:                mgr.GetClient(),
		Recorder:              eventRecorder,
		Metrics:               metrics,
		Storage:               storage,
		ControllerName:        controllerName,
		TokenCache:            tokenCache,
		DefaultServiceAccount: defaultServiceAccount,
		SPIFFEBroker:          spiffeBroker,
	}).SetupWithManager(mgr, controller.GitRepositoryReconcilerOptions{
		DependencyRequeueInterval: requeueDependency,
		RateLimiter:               helper.GetRateLimiter(rateLimiterOptions),
	}); err != nil {
		setupLog.Error(err, "unable to create controller", "controller", sourcev1.GitRepositoryKind)
		os.Exit(1)
	}

	if err := (&controller.HelmRepositoryReconciler{
		Client:         mgr.GetClient(),
		Recorder:       eventRecorder,
		Metrics:        metrics,
		Storage:        storage,
		Getters:        getters,
		ControllerName: controllerName,
		Cache:          helmIndexCache,
		TTL:            helmIndexCacheItemTTL,
		CacheRecorder:  cacheRecorder,
	}).SetupWithManager(mgr, controller.HelmRepositoryReconcilerOptions{
		RateLimiter: helper.GetRateLimiter(rateLimiterOptions),
	}); err != nil {
		setupLog.Error(err, "unable to create controller", "controller", sourcev1.HelmRepositoryKind)
		os.Exit(1)
	}

	if err := (&controller.HelmChartReconciler{
		Client:                mgr.GetClient(),
		Storage:               storage,
		Getters:               getters,
		Recorder:              eventRecorder,
		Metrics:               metrics,
		ControllerName:        controllerName,
		CosignVerifierFactory: CosignVerifierFactory,
		Cache:                 helmIndexCache,
		TTL:                   helmIndexCacheItemTTL,
		CacheRecorder:         cacheRecorder,
	}).SetupWithManager(ctx, mgr, controller.HelmChartReconcilerOptions{
		RateLimiter: helper.GetRateLimiter(rateLimiterOptions),
	}); err != nil {
		setupLog.Error(err, "unable to create controller", "controller", sourcev1.HelmChartKind)
		os.Exit(1)
	}

	if err := (&controller.BucketReconciler{
		Client:                mgr.GetClient(),
		Recorder:              eventRecorder,
		Metrics:               metrics,
		Storage:               storage,
		ControllerName:        controllerName,
		TokenCache:            tokenCache,
		DefaultServiceAccount: defaultServiceAccount,
		SPIFFEBroker:          spiffeBroker,
	}).SetupWithManager(mgr, controller.BucketReconcilerOptions{
		RateLimiter: helper.GetRateLimiter(rateLimiterOptions),
	}); err != nil {
		setupLog.Error(err, "unable to create controller", "controller", sourcev1.BucketKind)
		os.Exit(1)
	}

	if err := (&controller.OCIRepositoryReconciler{
		Client:                mgr.GetClient(),
		Storage:               storage,
		Recorder:              eventRecorder,
		ControllerName:        controllerName,
		TokenCache:            tokenCache,
		CosignVerifierFactory: CosignVerifierFactory,
		Metrics:               metrics,
		DefaultServiceAccount: defaultServiceAccount,
		SPIFFEBroker:          spiffeBroker,
	}).SetupWithManager(mgr, controller.OCIRepositoryReconcilerOptions{
		RateLimiter: helper.GetRateLimiter(rateLimiterOptions),
	}); err != nil {
		setupLog.Error(err, "unable to create controller", "controller", sourcev1.OCIRepositoryKind)
		os.Exit(1)
	}
	// +kubebuilder:scaffold:builder

	go func() {
		// Block until our controller manager is elected leader. We presume our
		// entire process will terminate if we lose leadership, so we don't need
		// to handle that.
		<-mgr.Elected()

		// Start the artifact server if running as leader.
		if err := artsrv.Start(ctx, &artifactOptions); err != nil {
			setupLog.Error(err, "artifact server error")
			os.Exit(1)
		}
	}()

	purgeStaleTempDirs(ctx, staleTempDirs)

	setupLog.Info("starting manager")
	if err := mgr.Start(ctx); err != nil {
		setupLog.Error(err, "problem running manager")
		os.Exit(1)
	}
}

func mustSetupManager(metricsAddr, healthAddr string, maxConcurrent int,
	watchOpts helper.WatchOptions, clientOpts client.Options, leaderOpts leaderelection.Options) ctrl.Manager {

	watchNamespace := ""
	if !watchOpts.AllNamespaces {
		watchNamespace = os.Getenv("RUNTIME_NAMESPACE")
	}

	watchSelector, err := helper.GetWatchSelector(watchOpts)
	if err != nil {
		setupLog.Error(err, "unable to configure watch label selector for manager")
		os.Exit(1)
	}

	var disableCacheFor []ctrlclient.Object
	shouldCache, err := features.Enabled(features.CacheSecretsAndConfigMaps)
	if err != nil {
		setupLog.Error(err, "unable to check feature gate "+features.CacheSecretsAndConfigMaps)
		os.Exit(1)
	}
	if !shouldCache {
		disableCacheFor = append(disableCacheFor, &corev1.Secret{}, &corev1.ConfigMap{})
	}

	leaderElectionId := fmt.Sprintf("%s-%s", controllerName, "leader-election")
	if watchOpts.LabelSelector != "" {
		leaderElectionId = leaderelection.GenerateID(leaderElectionId, watchOpts.LabelSelector)
	}

	restConfig := client.GetConfigOrDie(clientOpts)
	mgrConfig := ctrl.Options{
		Scheme:                        scheme,
		HealthProbeBindAddress:        healthAddr,
		LeaderElection:                leaderOpts.Enable,
		LeaderElectionReleaseOnCancel: leaderOpts.ReleaseOnCancel,
		LeaseDuration:                 &leaderOpts.LeaseDuration,
		RenewDeadline:                 &leaderOpts.RenewDeadline,
		RetryPeriod:                   &leaderOpts.RetryPeriod,
		LeaderElectionID:              leaderElectionId,
		Logger:                        ctrl.Log,
		Client: ctrlclient.Options{
			Cache: &ctrlclient.CacheOptions{
				DisableFor: disableCacheFor,
			},
		},
		Cache: ctrlcache.Options{
			ByObject: map[ctrlclient.Object]ctrlcache.ByObject{
				&sourcev1.GitRepository{}:  {Label: watchSelector},
				&sourcev1.HelmRepository{}: {Label: watchSelector},
				&sourcev1.HelmChart{}:      {Label: watchSelector},
				&sourcev1.Bucket{}:         {Label: watchSelector},
				&sourcev1.OCIRepository{}:  {Label: watchSelector},
			},
		},
		Metrics: metricsserver.Options{
			BindAddress:   metricsAddr,
			ExtraHandlers: pprof.GetHandlers(),
		},
		Controller: ctrlcfg.Controller{
			RecoverPanic:            new(true),
			MaxConcurrentReconciles: maxConcurrent,
		},
	}

	if watchNamespace != "" {
		mgrConfig.Cache.DefaultNamespaces = map[string]ctrlcache.Config{
			watchNamespace: ctrlcache.Config{},
		}
	}

	mgr, err := ctrl.NewManager(restConfig, mgrConfig)
	if err != nil {
		setupLog.Error(err, "unable to start manager")
		os.Exit(1)
	}
	return mgr
}

func mustSetupHelmLimits(indexLimit, chartLimit, chartFileLimit int64) {
	helm.MaxIndexSize = indexLimit
	helm.MaxChartSize = chartLimit
	helm.MaxChartFileSize = chartFileLimit
}

func mustInitHelmCache(maxSize int, itemTTL, purgeInterval string) (*cache.Cache, time.Duration) {
	if maxSize <= 0 {
		setupLog.Info("caching of Helm index files is disabled")
		return nil, -1
	}

	interval, err := time.ParseDuration(purgeInterval)
	if err != nil {
		setupLog.Error(err, "unable to parse Helm index cache purge interval")
		os.Exit(1)
	}

	ttl, err := time.ParseDuration(itemTTL)
	if err != nil {
		setupLog.Error(err, "unable to parse Helm index cache item TTL")
		os.Exit(1)
	}

	return cache.New(maxSize, interval), ttl
}

func envOrDefault(envName, defaultValue string) string {
	ret := os.Getenv(envName)
	if ret != "" {
		return ret
	}

	return defaultValue
}

// setupTempRoot points TMPDIR at a directory of this controller's own, so
// that every temporary file and directory it creates, including those of the
// Helm and Git libraries, lands in one place. Whatever a previous process
// left there, because it exited without running its deferred cleanup, is
// moved aside and returned for purgeStaleTempDirs to remove. A failure is
// logged and leaves TMPDIR unchanged, so that it does not prevent startup.
func setupTempRoot() []string {
	root := filepath.Join(os.TempDir(), controllerName)
	stale, err := util.PrepareTempRoot(root)
	if err != nil {
		setupLog.Error(err, "unable to set up tmp dir, stale tmp dirs will not be purged")
		return nil
	}
	if err := os.Setenv("TMPDIR", root); err != nil {
		setupLog.Error(err, "unable to set TMPDIR, stale tmp dirs will not be purged")
		return nil
	}
	return stale
}

// purgeStaleTempDirs removes the leftovers found by setupTempRoot in the
// background, so that the manager startup is not delayed.
func purgeStaleTempDirs(ctx context.Context, dirs []string) {
	const purgeTimeout = 2 * time.Minute

	if len(dirs) == 0 {
		return
	}

	setupLog.Info("purging stale tmp dirs", "count", len(dirs))
	go func() {
		ctx, cancel := context.WithTimeout(ctx, purgeTimeout)
		defer cancel()
		util.PurgeTempRoots(ctx, setupLog, dirs)
	}()
}
