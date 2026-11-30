import SwiftUI
import Charts
import GhostlineCore

/// Area + line chart of upstream latency over the last 60 seconds.
struct LatencyChart: View {
    var samples: [Double]
    var height: CGFloat = 130

    private struct Point: Identifiable {
        let index: Int
        let ms: Double
        var id: Int { index }
    }

    private var points: [Point] {
        samples.enumerated().map { Point(index: $0.offset, ms: $0.element) }
    }

    private var yMax: Double {
        let m = samples.max() ?? 0
        return max(10, (m * 1.3).rounded(.up))
    }

    var body: some View {
        Chart {
            ForEach(points) { p in
                AreaMark(x: .value("t", p.index), y: .value("ms", p.ms))
                    .foregroundStyle(
                        LinearGradient(colors: [Theme.neon.opacity(0.45), Theme.neon.opacity(0.0)],
                                       startPoint: .top, endPoint: .bottom)
                    )
                    .interpolationMethod(.monotone)
                LineMark(x: .value("t", p.index), y: .value("ms", p.ms))
                    .foregroundStyle(Theme.neon)
                    .lineStyle(StrokeStyle(lineWidth: 2))
                    .interpolationMethod(.monotone)
            }
        }
        .chartXScale(domain: 0...max(1, samples.count - 1))
        .chartYScale(domain: 0...yMax)
        .chartXAxis(.hidden)
        .chartYAxis {
            AxisMarks(position: .trailing, values: .automatic(desiredCount: 3)) { _ in
                AxisGridLine(stroke: StrokeStyle(lineWidth: 0.5, dash: [2, 4]))
                    .foregroundStyle(Theme.line)
                AxisValueLabel()
                    .font(Theme.mono(9))
                    .foregroundStyle(Theme.dim)
            }
        }
        .shadow(color: Theme.neon.opacity(0.35), radius: 6)
        .frame(height: height)
        .animation(.easeOut(duration: 0.4), value: samples)
    }
}

/// "latency · 60 seconds        7 ms" panel used on the dashboard.
struct LatencyPanel: View {
    var status: DaemonStatus

    private var samples: [Double] { status.latencyHistory ?? [] }
    private var current: Double { samples.last ?? status.avgLatencyMs }

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(alignment: .firstTextBaseline) {
                Text(tr("latency · 60 seconds"))
                    .font(Theme.mono(13, .bold))
                    .foregroundStyle(Theme.text)
                Spacer()
                Text(current > 0 ? "\(Int(current.rounded())) ms" : "–")
                    .font(Theme.mono(26, .bold))
                    .foregroundStyle(Theme.neon)
                    .shadow(color: Theme.neon.opacity(0.6), radius: 8)
            }
            if samples.isEmpty {
                Text(status.state == .connected
                     ? tr("The service is older than this app — update it to see the chart.")
                     : tr("Connect to see live latency."))
                    .font(Theme.mono(11)).foregroundStyle(Theme.dim)
                    .frame(maxWidth: .infinity, minHeight: 80, alignment: .center)
            } else {
                LatencyChart(samples: samples)
                HStack(spacing: 18) {
                    stat(tr("min"), samples.min() ?? 0)
                    stat(tr("avg"), samples.reduce(0, +) / Double(max(1, samples.count)))
                    stat(tr("max"), samples.max() ?? 0)
                    Spacer()
                }
            }
        }
        .padding(16)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Theme.panel)
        .overlay(RoundedRectangle(cornerRadius: 8).stroke(Theme.line, lineWidth: 1))
    }

    private func stat(_ label: String, _ v: Double) -> some View {
        HStack(spacing: 6) {
            Text(label).foregroundStyle(Theme.dim)
            Text("\(Int(v.rounded())) ms").foregroundStyle(Theme.cyan)
        }
        .font(Theme.mono(11))
    }
}
