using System.Threading.Channels;

namespace Tum.MlCascadeBench.Stages;

public readonly record struct DeepInspectionJob(
    string SampleId,
    float Stage3Score,
    bool GroundTruthMalicious,
    long EnqueuedTimestampTicks);

public sealed class AsyncDeepScorerStats
{
    public long EnqueuedCount { get; init; }
    public long DroppedCount { get; init; }
    public long ProcessedCount { get; init; }
    public double DropRatePercent => (EnqueuedCount + DroppedCount) > 0
        ? (double)DroppedCount * 100.0 / (EnqueuedCount + DroppedCount)
        : 0.0;
}

/// <summary>
/// Stage 4: Selective Async Off-Hot-Path Deep Scorer.
/// Uses a bounded <see cref="Channel{T}"/> with <see cref="BoundedChannelFullMode.DropWrite"/>
/// so hot-path ingestion never blocks when the off-hot-path INT8 ONNX queue saturates.
/// Worker tasks model published INT8 ONNX CPU inference latency (default: 20 ms/event across 2 workers).
/// </summary>
public sealed class AsyncDeepScorerQueue : IAsyncDisposable
{
    private readonly Channel<DeepInspectionJob> _channel;
    private readonly CancellationTokenSource _cts = new();
    private readonly Task[] _workers;
    private readonly int _simulatedInferenceDelayMs;

    private long _enqueued;
    private long _dropped;
    private long _processed;

    public AsyncDeepScorerQueue(int capacity = 1024, int workerCount = 2, int simulatedInferenceDelayMs = 20)
    {
        _simulatedInferenceDelayMs = simulatedInferenceDelayMs;
        // Use BoundedChannelFullMode.Wait so TryWrite() is non-blocking AND returns false when full,
        // allowing us to measure exact queue drops under saturation without blocking the hot path.
        _channel = Channel.CreateBounded<DeepInspectionJob>(new BoundedChannelOptions(capacity)
        {
            FullMode = BoundedChannelFullMode.Wait,
            SingleReader = workerCount == 1,
            SingleWriter = false
        });

        _workers = new Task[workerCount];
        for (int i = 0; i < workerCount; i++)
        {
            _workers[i] = Task.Run(() => WorkerLoopAsync(_cts.Token));
        }
    }

    public bool TryEnqueue(in DeepInspectionJob job)
    {
        if (_channel.Writer.TryWrite(job))
        {
            Interlocked.Increment(ref _enqueued);
            return true;
        }

        Interlocked.Increment(ref _dropped);
        return false;
    }

    private async Task WorkerLoopAsync(CancellationToken ct)
    {
        try
        {
            await foreach (DeepInspectionJob _ in _channel.Reader.ReadAllAsync(ct))
            {
                if (_simulatedInferenceDelayMs > 0)
                {
                    await Task.Delay(_simulatedInferenceDelayMs, ct);
                }
                Interlocked.Increment(ref _processed);
            }
        }
        catch (OperationCanceledException)
        {
            // Normal shutdown
        }
    }

    public AsyncDeepScorerStats GetStats() => new()
    {
        EnqueuedCount = Interlocked.Read(ref _enqueued),
        DroppedCount = Interlocked.Read(ref _dropped),
        ProcessedCount = Interlocked.Read(ref _processed)
    };

    public async ValueTask DisposeAsync()
    {
        _channel.Writer.TryComplete();
        _cts.Cancel();
        try
        {
            await Task.WhenAll(_workers);
        }
        catch (OperationCanceledException)
        {
        }
        _cts.Dispose();
    }
}
