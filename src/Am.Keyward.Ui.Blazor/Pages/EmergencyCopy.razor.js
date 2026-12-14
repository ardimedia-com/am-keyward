// Hands the emergency copy (a KDBX file streamed from the server) to the browser as a download. The Blob's object URL
// is revoked right after the click; the file is never kept on the server.
export async function downloadFile(fileName, streamReference) {
    const buffer = await streamReference.arrayBuffer();
    const url = URL.createObjectURL(new Blob([buffer], { type: "application/octet-stream" }));
    try {
        const link = document.createElement("a");
        link.href = url;
        link.download = fileName;
        link.rel = "noopener";
        document.body.appendChild(link);
        link.click();
        link.remove();
    } finally {
        setTimeout(() => URL.revokeObjectURL(url), 0);
    }
}
