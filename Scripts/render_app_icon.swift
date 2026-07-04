import AppKit
import Foundation

let outputURL = URL(fileURLWithPath: "work/MacOSBaselineAuditor.iconset", isDirectory: true)
try? FileManager.default.removeItem(at: outputURL)
try FileManager.default.createDirectory(at: outputURL, withIntermediateDirectories: true)

func color(_ red: CGFloat, _ green: CGFloat, _ blue: CGFloat, _ alpha: CGFloat = 1) -> NSColor {
    NSColor(calibratedRed: red, green: green, blue: blue, alpha: alpha)
}

func savePNG(_ image: NSImage, to url: URL) throws {
    guard let tiff = image.tiffRepresentation,
          let rep = NSBitmapImageRep(data: tiff),
          let data = rep.representation(using: .png, properties: [:])
    else {
        throw NSError(domain: "IconRender", code: 1)
    }
    try data.write(to: url)
}

func iconImage(pixelSize: Int) -> NSImage {
    let size = CGFloat(pixelSize)
    let image = NSImage(size: NSSize(width: size, height: size))
    image.lockFocus()

    let rect = NSRect(x: 0, y: 0, width: size, height: size)
    let corner = size * 0.22
    let tile = NSBezierPath(roundedRect: rect.insetBy(dx: size * 0.04, dy: size * 0.04), xRadius: corner, yRadius: corner)
    NSGradient(
        starting: color(0.08, 0.10, 0.13),
        ending: color(0.20, 0.23, 0.27)
    )?.draw(in: tile, angle: 90)

    color(1, 1, 1, 0.16).setStroke()
    tile.lineWidth = max(1, size * 0.012)
    tile.stroke()

    let shield = NSBezierPath()
    shield.move(to: NSPoint(x: size * 0.26, y: size * 0.66))
    shield.curve(to: NSPoint(x: size * 0.50, y: size * 0.83), controlPoint1: NSPoint(x: size * 0.34, y: size * 0.70), controlPoint2: NSPoint(x: size * 0.42, y: size * 0.78))
    shield.curve(to: NSPoint(x: size * 0.74, y: size * 0.66), controlPoint1: NSPoint(x: size * 0.58, y: size * 0.78), controlPoint2: NSPoint(x: size * 0.66, y: size * 0.70))
    shield.curve(to: NSPoint(x: size * 0.50, y: size * 0.19), controlPoint1: NSPoint(x: size * 0.73, y: size * 0.43), controlPoint2: NSPoint(x: size * 0.62, y: size * 0.27))
    shield.curve(to: NSPoint(x: size * 0.26, y: size * 0.66), controlPoint1: NSPoint(x: size * 0.38, y: size * 0.27), controlPoint2: NSPoint(x: size * 0.27, y: size * 0.43))
    shield.close()

    NSGradient(
        starting: color(0.12, 0.62, 0.78),
        ending: color(0.10, 0.55, 0.30)
    )?.draw(in: shield, angle: -35)

    color(1, 1, 1, 0.24).setStroke()
    shield.lineWidth = max(1, size * 0.018)
    shield.stroke()

    let check = NSBezierPath()
    check.move(to: NSPoint(x: size * 0.35, y: size * 0.50))
    check.line(to: NSPoint(x: size * 0.46, y: size * 0.39))
    check.line(to: NSPoint(x: size * 0.67, y: size * 0.61))
    check.lineCapStyle = .round
    check.lineJoinStyle = .round
    check.lineWidth = max(3, size * 0.075)
    color(0.96, 0.99, 1, 0.96).setStroke()
    check.stroke()

    let nodePositions: [(CGFloat, CGFloat)] = [
        (0.31, 0.78),
        (0.41, 0.87),
        (0.50, 0.90),
        (0.59, 0.87),
        (0.69, 0.78)
    ]
    for (x, y) in nodePositions {
        let radius = size * 0.025
        let nodeRect = NSRect(x: size * x - radius, y: size * y - radius, width: radius * 2, height: radius * 2)
        color(0.88, 0.94, 1, 0.95).setFill()
        NSBezierPath(ovalIn: nodeRect).fill()
    }

    image.unlockFocus()
    return image
}

let files: [(String, Int)] = [
    ("icon_16x16.png", 16),
    ("icon_16x16@2x.png", 32),
    ("icon_32x32.png", 32),
    ("icon_32x32@2x.png", 64),
    ("icon_128x128.png", 128),
    ("icon_128x128@2x.png", 256),
    ("icon_256x256.png", 256),
    ("icon_256x256@2x.png", 512),
    ("icon_512x512.png", 512),
    ("icon_512x512@2x.png", 1024)
]

for (name, size) in files {
    try savePNG(iconImage(pixelSize: size), to: outputURL.appendingPathComponent(name))
}
