import SwiftUI
import CoreImage.CIFilterBuiltins

struct AddContactView: View {
    @EnvironmentObject private var store: VaultStore
    @Environment(\.dismiss) private var dismiss
    @State private var pasted = ""
    @State private var message: String?
    @State private var scanning = false

    private var code: String { store.vault?.sharePayload?.encoded() ?? "" }

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(spacing: 18) {
                    Text("Jouw code")
                        .font(.headline)
                        .frame(maxWidth: .infinity, alignment: .leading)

                    if let image = qrImage(for: code) {
                        Image(uiImage: image)
                            .interpolation(.none)
                            .resizable()
                            .scaledToFit()
                            .frame(maxWidth: 260)
                            .padding(12)
                            .background(.white, in: RoundedRectangle(cornerRadius: 14))
                    }

                    Text(code)
                        .font(.system(.caption2, design: .monospaced))
                        .textSelection(.enabled)
                        .lineLimit(4)
                        .frame(maxWidth: .infinity)

                    HStack {
                        Button {
                            UIPasteboard.general.string = code
                            message = "Code gekopieerd."
                        } label: { Label("Kopieer", systemImage: "doc.on.doc") }
                        ShareLink(item: code) { Label("Deel", systemImage: "square.and.arrow.up") }
                    }
                    .buttonStyle(.bordered)

                    Divider().padding(.vertical, 4)

                    Text("Contact toevoegen")
                        .font(.headline)
                        .frame(maxWidth: .infinity, alignment: .leading)
                    TextField("Plak hier de OB2-code of link", text: $pasted, axis: .vertical)
                        .textFieldStyle(.roundedBorder)
                        .autocorrectionDisabled()
                        .textInputAutocapitalization(.never)
                    HStack {
                        Button {
                            Task {
                                message = await store.addContact(pasted)
                                pasted = ""
                            }
                        } label: { Label("Toevoegen", systemImage: "person.badge.plus") }
                            .buttonStyle(.borderedProminent)
                        Button { scanning = true } label: { Label("Scan QR", systemImage: "qrcode.viewfinder") }
                            .buttonStyle(.bordered)
                    }

                    if let message {
                        Text(message).font(.footnote).foregroundStyle(.secondary)
                    }
                }
                .padding(20)
            }
            .navigationTitle("Toevoegen")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) { Button("Klaar") { dismiss() } }
            }
            .sheet(isPresented: $scanning) {
                QRScannerView { scanned in
                    scanning = false
                    Task {
                        message = await store.addContact(scanned)
                        if message?.hasPrefix("Toegevoegd") == true { dismiss() }
                    }
                }
                .ignoresSafeArea()
            }
        }
    }

    private func qrImage(for text: String) -> UIImage? {
        guard !text.isEmpty else { return nil }
        let filter = CIFilter.qrCodeGenerator()
        filter.message = Data(text.utf8)
        filter.correctionLevel = "M"
        guard let output = filter.outputImage?.transformed(by: CGAffineTransform(scaleX: 10, y: 10)),
              let cgImage = CIContext().createCGImage(output, from: output.extent)
        else { return nil }
        return UIImage(cgImage: cgImage)
    }
}
