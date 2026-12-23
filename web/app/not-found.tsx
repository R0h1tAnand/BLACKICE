import Link from "next/link";

export default function NotFound() {
  return (
    <>
      <h1>There is nothing at this address</h1>
      <p className="text-muted mt-2 mb-5">The sample may have been deleted.</p>
      <Link href="/" className="btn btn-primary">
        Back to samples
      </Link>
    </>
  );
}
